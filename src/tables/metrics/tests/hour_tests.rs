//! Tests of the marks and of settling.

use std::collections::BTreeMap;

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::*;
use crate::{CustomerSensorPart, CustomerSensorPeriods};

#[test]
fn a_row_marks_its_hour_and_a_repeat_does_not() {
    let f = Fixture::new();
    let table = f.table();
    for source in [sensor("h", "a"), host("h"), data_store("h", "a")] {
        put_minute(&table, &source, BASE - MINUTE, None);
        assert!(is_marked(&table, &source, BASE));
        settle(&table, &source, BASE, None);
        assert!(!is_marked(&table, &source, BASE));
        assert_eq!(
            try_put(&table, &source, BASE - MINUTE, None),
            MetricStoreOutcome::Repeat
        );
        assert!(!is_marked(&table, &source, BASE));

        // A late row marks it again, and the new row replaces the earlier one.
        put_minute(&table, &source, BASE - 2 * MINUTE, None);
        assert!(is_marked(&table, &source, BASE));
        settle(&table, &source, BASE, None);
        assert_eq!(
            table.latest_hour(&source).unwrap(),
            Some(MetricHour {
                end: BASE,
                values: hour_row(&source, 2, None),
            })
        );
        // Settled without a row, it has none.
        put_minute(&table, &source, BASE - 3 * MINUTE, None);
        settle_without(&table, &source, BASE);
        assert!(!is_marked(&table, &source, BASE));
        assert_eq!(table.latest_hour(&source).unwrap(), None);
        assert_eq!(ends(&table, &source).len(), 3);
    }
}

#[test]
fn an_hour_that_changed_since_it_was_read_is_not_settled() {
    let f = Fixture::new();
    let table = f.table();
    for source in [sensor("h", "a"), host("h"), data_store("h", "a")] {
        put_minute(&table, &source, BASE - 2 * MINUTE, Some(A));
        settle(&table, &source, BASE, Some(A));
        put_minute(&table, &source, BASE - MINUTE, Some(A));
        let reading = read(&table, &source, BASE);
        let row = hour_row(&source, 2, Some(A));
        let assert_changed = |reading: &MetricHourReading| {
            let before = f.dump();
            for row in [Some(&row), None] {
                assert_eq!(
                    table.settle_hour(reading, row).unwrap(),
                    MetricSettleOutcome::Changed
                );
            }
            assert_eq!(f.dump(), before);
        };
        // A row was stored.
        put_minute(&table, &source, BASE, Some(B));
        assert_changed(&reading);
        // A row was deleted, by age. The mark stays.
        let reading = read(&table, &source, BASE);
        assert_eq!(reading.minutes().len(), 3);
        let mut run = MetricRetentionRun::new(BASE - MINUTE, 0);
        while !table.retention_step(&mut run).unwrap() {}
        assert_changed(&reading);
        // An hour read twice is settled once.
        let [first, second] = [(); 2].map(|()| read(&table, &source, BASE));
        assert_eq!(
            table.settle_hour(&first, Some(&row)).unwrap(),
            MetricSettleOutcome::Settled
        );
        assert_eq!(
            table.settle_hour(&second, None).unwrap(),
            MetricSettleOutcome::NotMarked
        );
        assert!(table.latest_hour(&source).unwrap().is_some());
        // It is marked anew in between, with as many rows as before.
        put_minute(&table, &source, BASE - 1, Some(A));
        assert_changed(&second);
    }
}

/// A row that commits between the check and the commit of the settling.
#[test]
fn a_row_stored_just_before_the_commit_keeps_the_hour_from_being_settled() {
    let f = Fixture::new();
    let table = f.table();
    let source = sensor("h", "a");
    put_minute(&table, &source, BASE, None);
    let reading = read(&table, &source, BASE);
    before_next_commit(|table| put_minute(table, &sensor("h", "a"), BASE - 1, None));
    let row = hour_row(&source, 1, None);
    let outcome = table.settle_hour(&reading, Some(&row)).unwrap();
    assert_hook_ran();
    assert_eq!(outcome, MetricSettleOutcome::Changed);
    assert!(is_marked(&table, &source, BASE));
    assert_eq!(table.latest_hour(&source).unwrap(), None);
}

/// Two rows of one hour stored at once: the later one is tried again, and the
/// revision of the hour is that of both.
#[test]
fn an_hour_settled_just_before_the_commit_of_a_row_is_marked_again() {
    let f = Fixture::new();
    let table = f.table();
    let source = host("h");
    put_minute(&table, &source, BASE, None);
    before_next_commit(|table| settle(table, &host("h"), BASE, None));
    put_minute(&table, &source, BASE - 1, None);
    assert_hook_ran();
    assert!(is_marked(&table, &source, BASE));
    assert_eq!(read(&table, &source, BASE).minutes().len(), 2);
}

#[test]
fn a_restart_between_storing_and_settling_loses_no_hour() {
    let mut f = Fixture::new();
    let source = sensor("h", "a");
    put_minute(&f.table(), &source, BASE, None);
    let reading = read(&f.table(), &source, BASE);
    f.reopen();
    assert_eq!(marks(&f.table()), [marked(&source, BASE)]);
    // What was read before still holds.
    let row = hour_row(&source, 1, None);
    assert_eq!(
        f.table().settle_hour(&reading, Some(&row)).unwrap(),
        MetricSettleOutcome::Settled
    );
    f.reopen();
    assert_eq!(marks(&f.table()), []);
    assert_eq!(hour_ends(&f.table(), &source), [BASE]);
}

/// A reading from before a restore settles nothing if the restored hour has other
/// rows.
#[test]
fn a_reading_from_before_a_restore_settles_no_other_rows() {
    let mut f = Fixture::new();
    let source = host("h");
    put_minute(&f.table(), &source, BASE, None);
    f.store_mut().backup(true, 1).unwrap();
    put_minute(&f.table(), &source, BASE - 1, None);
    let reading = read(&f.table(), &source, BASE);
    f.store_mut().restore_from_latest_backup().unwrap();
    assert_eq!(
        f.table().settle_hour(&reading, None).unwrap(),
        MetricSettleOutcome::Changed
    );
    assert_eq!(read(&f.table(), &source, BASE).minutes().len(), 1);
}

#[test]
fn a_row_of_another_kind_than_the_source_is_refused() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [sensor("h", "a"), host("h"), data_store("h", "a")];
    for source in &sources {
        put_minute(&table, source, BASE, None);
    }
    let before = f.dump();
    for source in &sources {
        let reading = read(&table, source, BASE);
        for other in sources.iter().filter(|other| *other != source) {
            let row = hour_row(other, 1, None);
            assert!(table.settle_hour(&reading, Some(&row)).is_err());
        }
    }
    assert_eq!(f.dump(), before);
}

#[test]
fn marked_hours_are_listed_in_order_and_after_one() {
    let f = Fixture::new();
    let table = f.table();
    let sources = [host("a"), sensor("a", "s"), sensor("a.b", "s"), host("b")];
    let mut expected = Vec::new();
    for hour in 0..5 {
        for source in &sources {
            let end = BASE + hour * HOUR;
            put_minute(&table, source, end - MINUTE, None);
            expected.push(marked(source, end));
        }
    }
    assert_eq!(marks(&table), expected);
    // Those that ended at or before a time.
    let until = |time| table.marked_hours(time, None, usize::MAX).unwrap();
    assert_eq!(until(BASE + HOUR), expected[..8]);
    assert_eq!(until(BASE + HOUR - 1), expected[..4]);
    assert_eq!(until(BASE - 1), []);
    assert_eq!(table.marked_hours(i64::MAX, None, 0).unwrap(), []);

    // The first ones are never settled, and the later ones are found all the
    // same. The last one listed can be settled by the time of the next list.
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let listed = table
            .marked_hours(BASE + 3 * HOUR, after.as_ref(), 3)
            .unwrap();
        let Some(tail) = listed.last().cloned() else {
            break;
        };
        assert!(listed.len() <= 3);
        if seen.len() >= 6 {
            settle(&table, &tail.source, tail.end, None);
        }
        seen.extend(listed);
        after = Some(tail);
    }
    assert_eq!(seen, expected[..16]);
    assert_eq!(until(BASE), expected[..4]);
    // A start after the end lists none, and one that is no hour is only a place.
    let past = marked(&host("a"), BASE + 4 * HOUR);
    assert_eq!(
        table.marked_hours(BASE, Some(&past), usize::MAX).unwrap(),
        []
    );
    let place = marked(&host("a"), BASE + 3 * HOUR + 1);
    assert_eq!(
        table
            .marked_hours(i64::MAX, Some(&place), usize::MAX)
            .unwrap(),
        expected[16..]
    );
}

/// The owner of a host changes within an hour that was settled with a row before.
/// After the change it is settled without one, and the deletion for the first
/// customer leaves the rows of the other owner, with the hour marked.
#[test]
fn an_hour_in_which_the_owner_of_a_host_changed_has_no_row() {
    for source in [host("h"), data_store("h", "d")] {
        for (from, to) in [(Some(A), Some(B)), (None, Some(A)), (Some(A), None)] {
            let f = Fixture::new();
            let table = f.table();
            let owners = [from, from, to, to];
            for (minute, owner) in (1..).zip(owners).take(2) {
                put_minute(&table, &source, BASE + minute * MINUTE, owner);
            }
            let hour = BASE + HOUR;
            settle(&table, &source, hour, from);
            assert_eq!(hour_ends(&table, &source), [hour]);
            for (minute, owner) in (1..).zip(owners).skip(2) {
                put_minute(&table, &source, BASE + minute * MINUTE, owner);
            }
            let stored = |table: &MetricsTable<'_>| -> Vec<Option<u32>> {
                table
                    .minutes(&source, BASE, hour, Direction::Forward, None)
                    .unwrap()
                    .into_iter()
                    .map(|row| match row.values {
                        MetricMinuteValues::Host(row) => row.customer_id,
                        MetricMinuteValues::DataStore(row) => row.customer_id,
                        MetricMinuteValues::Sensor(_) => panic!("the row is not of a sensor"),
                    })
                    .collect()
            };
            assert_eq!(stored(&table), owners);
            settle_without(&table, &source, hour);
            assert_eq!(hour_ends(&table, &source), NO_TIMES);
            assert_eq!(marks(&table), []);
            // Each row keeps its owner.
            assert_eq!(stored(&table), owners);

            let mut run = MetricCustomerDeletionRun::new(A, &[]).unwrap();
            while !table.customer_deletion_step(&mut run).unwrap() {}
            let other = if from == Some(A) { to } else { from };
            assert_eq!(stored(&table), [other, other]);
            assert_eq!(marks(&table), [marked(&source, hour)]);
            assert!(!table.holds_customer(A).unwrap());
        }
    }
}

/// What the last settling of an hour was computed from.
type Settled = BTreeMap<(MetricSource, i64), Vec<i64>>;

/// Asserts that each hour with one-minute rows is marked, or was settled from the
/// rows it has or from more, of which the others were deleted by age.
fn assert_every_hour_is_accounted_for(table: &MetricsTable<'_>, settled: &Settled, aged: i64) {
    let mut hours: BTreeMap<(MetricSource, i64), Vec<i64>> = BTreeMap::new();
    for source in table.minute_sources(None).unwrap() {
        for end in ends(table, &source) {
            let hour = metric_hour_end(end).unwrap();
            hours.entry((source.clone(), hour)).or_default().push(end);
        }
    }
    let marks = marks(table);
    for mark in &marks {
        assert!(
            hours.contains_key(&(mark.source.clone(), mark.end)),
            "{mark:?} has no rows"
        );
    }
    for ((source, hour), rows) in hours {
        if marks.contains(&marked(&source, hour)) {
            continue;
        }
        let from = settled
            .get(&(source.clone(), hour))
            .unwrap_or_else(|| panic!("{source:?} {hour} is neither marked nor settled"));
        let kept: Vec<i64> = from.iter().copied().filter(|end| *end >= aged).collect();
        let present: Vec<i64> = rows.iter().copied().filter(|end| *end >= aged).collect();
        assert_eq!(present, kept, "{source:?} {hour}");
        assert!(rows.iter().all(|end| from.contains(end)));
    }
}

/// Any sequence of storing, reading, settling, deleting and restarting, with the
/// readings used long after they were made.
#[test]
fn every_hour_is_marked_or_settled_from_its_rows_after_any_sequence() {
    let sources = [
        sensor("h", "a"),
        sensor("h", "b"),
        host("h"),
        data_store("i", "d"),
    ];
    let mut rng = StdRng::seed_from_u64(1549);
    let mut f = Fixture::new();
    let mut settled = Settled::new();
    let mut readings: Vec<MetricHourReading> = Vec::new();
    let mut aged = i64::MIN;
    let mut counts = [0; 3];
    for step in 0..1_500 {
        let table = f.table();
        match rng.random_range(0..100) {
            0..55 => {
                let source = &sources[rng.random_range(0..sources.len())];
                let end = BASE + rng.random_range(0..40) * 9 * MINUTE;
                let customer = [None, Some(A), Some(B)][rng.random_range(0..3)];
                // The caller stores nothing older than it deletes.
                if end >= aged {
                    try_put(&table, source, end, customer);
                }
            }
            55..70 => {
                let marks = marks(&table);
                if !marks.is_empty() {
                    let hour = &marks[rng.random_range(0..marks.len())];
                    readings.extend(table.read_marked_hour(hour).unwrap());
                }
            }
            70..95 => {
                if !readings.is_empty() {
                    let reading = readings.swap_remove(rng.random_range(0..readings.len()));
                    let MarkedMetricHour { source, end } = reading.hour().clone();
                    let row = hour_row(&source, 1, None);
                    let row = rng.random_bool(0.7).then_some(&row);
                    match table.settle_hour(&reading, row).unwrap() {
                        MetricSettleOutcome::Settled => {
                            counts[0] += 1;
                            let rows = reading.minutes().iter().map(|row| row.end).collect();
                            settled.insert((source.clone(), end), rows);
                            assert_eq!(hour_ends(&table, &source).contains(&end), row.is_some());
                        }
                        MetricSettleOutcome::Changed => counts[1] += 1,
                        MetricSettleOutcome::NotMarked => counts[2] += 1,
                    }
                }
            }
            95..97 => {
                let start = BASE + rng.random_range(0..300) * MINUTE;
                let periods = CustomerSensorPeriods {
                    sensor: "piglet.h".to_string(),
                    periods: vec![CustomerSensorPart {
                        start: Some(start),
                        end: Some(start + 40 * MINUTE),
                    }],
                };
                let mut run = MetricCustomerDeletionRun::new(A, &[periods]).unwrap();
                run = run.with_limits(20, 3);
                // It can stop after any step.
                for _ in 0..rng.random_range(1..40) {
                    table.customer_deletion_step(&mut run).unwrap();
                }
            }
            97 => {
                if step > 700 {
                    aged = aged.max(BASE + rng.random_range(0..150) * MINUTE);
                    let mut run = MetricRetentionRun::new(aged, aged).with_limits(20, 3);
                    while !table.retention_step(&mut run).unwrap() {}
                }
            }
            _ => f.reopen(),
        }
        assert_every_hour_is_accounted_for(&f.table(), &settled, aged);
    }
    assert!(counts.iter().all(|count| *count > 5), "{counts:?}");
}
