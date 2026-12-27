//! Tests of the reads.

use super::*;

const NONE: [MetricMinute; 0] = [];

/// Names of which one is the beginning of another, or has a terminator in it.
fn similar_sources() -> Vec<MetricSource> {
    let mut sources = Vec::new();
    for name in ["", "a", "a\0", "a.b", "ab", "b"] {
        sources.push(host(name));
        for key in ["", "k", "k\0", "k1"] {
            sources.push(sensor(name, key));
            sources.push(data_store(name, key));
        }
    }
    sources.sort_unstable();
    sources
}

#[test]
fn a_range_excludes_its_start_and_includes_its_end() {
    let f = Fixture::new();
    let table = f.table();
    let source = host("h");
    let all: Vec<i64> = (0..5).map(|n| BASE + n * MINUTE).collect();
    for end in &all {
        put_minute(&table, &source, *end, None);
        settle(&table, &source, metric_hour_end(*end).unwrap(), None);
    }
    let read = |after, until, direction, limit| -> Vec<i64> {
        table
            .minutes(&source, after, until, direction, limit)
            .unwrap()
            .into_iter()
            .map(|row| row.end)
            .collect()
    };
    let (first, last) = (all[1], all[3]);
    assert_eq!(read(first, last, Direction::Forward, None), all[2..=3]);
    assert_eq!(
        read(first - 1, last - 1, Direction::Forward, None),
        all[1..=2]
    );
    assert_eq!(
        read(first, last, Direction::Reverse, None),
        [all[3], all[2]]
    );
    assert_eq!(read(BASE - 1, last, Direction::Forward, Some(2)), all[..2]);
    assert_eq!(
        read(BASE - 1, last, Direction::Reverse, Some(2)),
        [all[3], all[2]]
    );
    assert_eq!(read(BASE - 1, last, Direction::Forward, Some(0)), NO_TIMES);
    assert_eq!(read(i64::MIN, i64::MAX, Direction::Reverse, None).len(), 5);
    for (after, until) in [
        (first, first),
        (last, first),
        (first, first + 1),
        (i64::MAX, i64::MAX),
        (i64::MAX, i64::MIN),
        (last + MINUTE, i64::MAX),
    ] {
        for direction in [Direction::Forward, Direction::Reverse] {
            assert_eq!(
                read(after, until, direction, None),
                NO_TIMES,
                "{after} {until}"
            );
        }
    }

    // The same for the one-hour rows, which end at BASE and an hour later.
    let hours = |after, until, direction, limit| -> Vec<i64> {
        table
            .hours(&source, after, until, direction, limit)
            .unwrap()
            .into_iter()
            .map(|row| row.end)
            .collect()
    };
    let next = BASE + HOUR;
    assert_eq!(hours(BASE, next, Direction::Forward, None), [next]);
    assert_eq!(hours(BASE - 1, next - 1, Direction::Forward, None), [BASE]);
    assert_eq!(hours(0, next, Direction::Reverse, None), [next, BASE]);
    assert_eq!(hours(0, next, Direction::Reverse, Some(1)), [next]);
    assert_eq!(hours(next, BASE, Direction::Forward, None), NO_TIMES);
}

#[test]
fn the_latest_row_is_by_end_time() {
    let f = Fixture::new();
    let table = f.table();
    let source = data_store("h", "d");
    let minute = |time| {
        let row = table.latest_minute_until(&source, time).unwrap();
        row.map(|row| row.end)
    };
    let hour = |time| {
        let row = table.latest_hour_until(&source, time).unwrap();
        row.map(|row| row.end)
    };
    assert_eq!(table.latest_minute(&source).unwrap(), None);
    assert_eq!(table.latest_hour(&source).unwrap(), None);
    for end in [BASE, BASE + HOUR, BASE - HOUR] {
        put_minute(&table, &source, end, None);
        settle(&table, &source, end, None);
    }
    assert_eq!(
        table.latest_minute(&source).unwrap().unwrap().end,
        BASE + HOUR
    );
    assert_eq!(
        table.latest_hour(&source).unwrap().unwrap().end,
        BASE + HOUR
    );
    for (time, expected) in [
        (BASE + HOUR, Some(BASE + HOUR)),
        (BASE + HOUR - 1, Some(BASE)),
        (BASE, Some(BASE)),
        (BASE - HOUR, Some(BASE - HOUR)),
        (BASE - HOUR - 1, None),
        (i64::MIN, None),
    ] {
        assert_eq!(minute(time), expected);
        assert_eq!(hour(time), expected);
    }
}

#[test]
fn the_row_stored_last_is_by_the_order_of_storing() {
    let mut f = Fixture::new();
    for source in [sensor("h", "a"), host("h"), data_store("h", "a")] {
        assert_eq!(f.table().last_stored_minute(&source).unwrap(), None);
        put_minute(&f.table(), &source, BASE, Some(A));
        put_minute(&f.table(), &source, BASE + MINUTE, Some(A));
        // The clock is set back.
        put_minute(&f.table(), &source, BASE - HOUR, Some(B));
    }
    let last = |f: &Fixture, source: &MetricSource| {
        let row = f.table().last_stored_minute(source).unwrap();
        row.map(|row| row.end)
    };
    for reopened in [false, true] {
        if reopened {
            f.reopen();
        }
        for source in [sensor("h", "a"), host("h"), data_store("h", "a")] {
            assert_eq!(last(&f, &source), Some(BASE - HOUR));
            // A repeat was not stored.
            assert_eq!(
                try_put(&f.table(), &source, BASE, None),
                MetricStoreOutcome::Repeat
            );
            assert_eq!(last(&f, &source), Some(BASE - HOUR));
            assert_eq!(
                f.table().last_stored_minute(&source).unwrap(),
                f.table().latest_minute_until(&source, BASE - HOUR).unwrap()
            );
        }
    }
    // Once the row is deleted, there is none, until another is stored.
    let mut run = MetricRetentionRun::new(BASE, 0);
    while !f.table().retention_step(&mut run).unwrap() {}
    for source in [sensor("h", "a"), host("h"), data_store("h", "a")] {
        assert_eq!(ends(&f.table(), &source), [BASE, BASE + MINUTE]);
        assert_eq!(last(&f, &source), None);
        put_minute(&f.table(), &source, BASE + 1, None);
        assert_eq!(last(&f, &source), Some(BASE + 1));
    }
}

#[test]
fn no_read_returns_a_row_of_another_source() {
    let f = Fixture::new();
    let table = f.table();
    let sources = similar_sources();
    // Every source has rows at times of its own.
    let end_of = |n: usize| BASE + i64::try_from(n).unwrap() * HOUR;
    for (n, source) in sources.iter().enumerate() {
        if n % 2 == 0 {
            put_minute(&table, source, end_of(n), None);
            settle(&table, source, end_of(n), None);
        }
    }
    let mut stored = Vec::new();
    for (n, source) in sources.iter().enumerate() {
        if n % 2 == 0 {
            stored.push(source.clone());
            assert_eq!(ends(&table, source), [end_of(n)], "{source:?}");
            assert_eq!(hour_ends(&table, source), [end_of(n)]);
            assert_eq!(table.latest_minute(source).unwrap().unwrap().end, end_of(n));
        } else {
            for direction in [Direction::Forward, Direction::Reverse] {
                let rows = table.minutes(source, i64::MIN, i64::MAX, direction, None);
                assert_eq!(rows.unwrap(), NONE, "{source:?}");
            }
            assert_eq!(hour_ends(&table, source), NO_TIMES);
            assert_eq!(table.latest_minute(source).unwrap(), None);
            assert_eq!(table.latest_hour(source).unwrap(), None);
            assert_eq!(table.last_stored_minute(source).unwrap(), None);
        }
    }
    assert_eq!(table.minute_sources(None).unwrap(), stored);
    assert_eq!(table.hour_sources(None).unwrap(), stored);
    for name in ["", "a", "a\0", "a.b", "ab", "b", "c", "a."] {
        let of_host: Vec<_> = stored
            .iter()
            .filter(|source| source.host == name)
            .cloned()
            .collect();
        assert_eq!(table.minute_sources(Some(name)).unwrap(), of_host);
        assert_eq!(table.hour_sources(Some(name)).unwrap(), of_host);
    }
}

#[test]
fn the_sources_of_minutes_and_of_hours_are_listed_apart() {
    let f = Fixture::new();
    let table = f.table();
    assert_eq!(table.minute_sources(None).unwrap(), []);
    let (old, new) = (sensor("h", "a"), host("i"));
    put_minute(&table, &old, BASE, None);
    settle(&table, &old, BASE, None);
    for minute in 0..100 {
        put_minute(&table, &new, BASE + minute * MINUTE, None);
    }
    let mut run = MetricRetentionRun::new(BASE, 0);
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(
        table.minute_sources(None).unwrap(),
        [old.clone(), new.clone()]
    );
    let mut run = MetricRetentionRun::new(BASE + 1, 0);
    while !table.retention_step(&mut run).unwrap() {}
    assert_eq!(table.minute_sources(None).unwrap(), [new]);
    assert_eq!(table.minute_sources(Some("h")).unwrap(), []);
    assert_eq!(
        table.hour_sources(None).unwrap(),
        std::slice::from_ref(&old)
    );
    assert_eq!(table.hour_sources(Some("h")).unwrap(), [old]);
}

#[test]
fn a_customer_is_held_as_long_as_one_row_of_either_kind_holds_it() {
    for source in [host("h"), data_store("h", "d")] {
        let f = Fixture::new();
        let table = f.table();
        // Rows of sensors hold no customer, whatever their bytes look like.
        put_minute(&table, &sensor("a", "s"), BASE, None);
        put_minute(&table, &host("a"), BASE, None);
        assert!(!table.holds_customer(A).unwrap());
        for minute in 0..10 {
            put_minute(&table, &source, BASE + minute * MINUTE, Some(B));
        }
        put_minute(&table, &source, BASE - HOUR, Some(A));
        assert!(table.holds_customer(A).unwrap());
        assert!(table.holds_customer(B).unwrap());
        assert!(!table.holds_customer(3).unwrap());
        // Only the one-hour row is left of it.
        settle(&table, &source, BASE - HOUR, Some(A));
        let mut run = MetricRetentionRun::new(BASE, 0);
        while !table.retention_step(&mut run).unwrap() {}
        assert_eq!(ends(&table, &source).len(), 10);
        assert!(table.holds_customer(A).unwrap());

        let mut run = MetricCustomerDeletionRun::new(A, &[]).unwrap();
        while !table.customer_deletion_step(&mut run).unwrap() {}
        assert!(!table.holds_customer(A).unwrap());
        assert!(table.holds_customer(B).unwrap());
    }
}
