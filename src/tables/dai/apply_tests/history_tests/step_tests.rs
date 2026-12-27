//! Tests of a run of retention made step by step: that it leaves what one
//! call for the whole run left, how much a step does, and what may happen
//! between two steps.

use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

use self::content_tests::{
    EXPECTED, changes, content, cursors_of, every_row, observation, store_vdi, summary, vdi_state,
};
use super::super::super::retention::{
    DaiRetentionRun, ExpiryLimits, OBSERVATIONS_VISITED, Place, StepLimits,
};
use super::*;

/// The limits of a step that does as little as possible.
const ONE: StepLimits = StepLimits {
    folded: 1,
    summaries: ExpiryLimits {
        visited: 1,
        deleted: 1,
    },
    sent: ExpiryLimits {
        visited: 1,
        deleted: 1,
    },
};
/// The start of a slot whose observations are folded at [`NOON`].
const OLD: i64 = NOON - 8 * DAY;
const DNS_OF_A: (&str, Kind) = (A, Kind::DnsName);

/// Makes the next step of `run` and returns whether the run is finished.
fn step(f: &Fixture, run: &mut DaiRetentionRun) -> bool {
    f.store.apply_dai_retention_step(run).unwrap()
}

/// Makes every step left of `run` and returns how many there were.
fn finish(f: &Fixture, run: &mut DaiRetentionRun) -> usize {
    1 + std::iter::repeat_with(|| step(f, run))
        .take_while(|finished| !finished)
        .count()
}

/// Stores `rows` with the cursor rows that their observations have.
fn store_with_cursors(f: &Fixture, rows: &[Stored]) {
    f.store_rows(rows);
    f.store_rows(&cursors_of(rows));
}

/// Returns observations of [`CUSTOMER`] in `count` slots from `first` on.
fn observations(pair: (&str, Kind), first: i64, count: usize) -> Vec<Stored> {
    (0..)
        .take(count)
        .map(|n| observation(pair, first + n * 5 * MINUTE, 1, None, CUSTOMER))
        .collect()
}

fn observation_count(f: &Fixture) -> usize {
    f.count(tables::DAI_OBSERVATIONS)
}

/// Makes the folding steps of `run` and returns how many observations each
/// folded.
fn folding_steps(f: &Fixture, run: &mut DaiRetentionRun) -> Vec<usize> {
    let mut folded = Vec::new();
    while matches!(run.place(), Place::Observations(_)) {
        let before = observation_count(f);
        assert!(!step(f, run));
        folded.push(before - observation_count(f));
    }
    folded
}

/// Returns what `read` returns, and how many entries, markers of deleted rows
/// included, the iterators of `RocksDB` pass in it.
fn entries_passed<T>(read: impl FnOnce() -> T) -> (T, u64) {
    let mut context = PerfContext::default();
    set_perf_stats(PerfStatsLevel::EnableCount);
    context.reset();
    let result = read();
    let passed = context.metric(PerfMetric::InternalKeySkippedCount)
        + context.metric(PerfMetric::InternalDeleteSkippedCount);
    set_perf_stats(PerfStatsLevel::Disable);
    (result, passed)
}

fn summaries(f: &Fixture) -> Vec<SeenRow> {
    f.rows(tables::DAI_OBSERVATION_SUMMARIES)
        .into_iter()
        .map(|(_, value)| tables::deserialize(&value).unwrap())
        .collect()
}

mod between_tests;
mod content_tests;

// ---- How much a step does ----

#[test]
fn a_run_can_be_sent_and_does_nothing_once_finished() {
    fn is_send<T: Send>(_: &T) {}
    let f = periods();
    let mut run = DaiRetentionRun::new(NOON);
    is_send(&run);
    finish(&f, &mut run);
    store_with_cursors(&f, &observations(DNS_OF_A, OLD, 1));
    assert!(step(&f, &mut run));
    assert_eq!(observation_count(&f), 1);
}

#[test]
fn a_step_folds_up_to_the_limit_of_one_sensor_and_kind() {
    let limits = StepLimits { folded: 3, ..ONE };
    // The last step finds no further sensor and kind. A full step does not
    // know yet that nothing is left behind it.
    for (count, steps) in [
        (0, vec![0, 0]),
        (1, vec![1, 0]),
        (2, vec![2, 0]),
        (3, vec![3, 0, 0]),
        (4, vec![3, 1, 0]),
    ] {
        let f = periods();
        // One that is not old, so that the cursor row is there for none, too.
        let mut rows = observations(DNS_OF_A, OLD, count);
        rows.push(observation(DNS_OF_A, NOON, 1, None, CUSTOMER));
        store_with_cursors(&f, &rows);
        let mut run = DaiRetentionRun::with_limits(NOON, limits);
        assert_eq!(folding_steps(&f, &mut run), steps, "{count} old ones");
        assert_eq!(observation_count(&f), 1);
        let folded = summaries(&f);
        assert_eq!(folded.len(), count.min(1));
        for row in folded {
            assert_eq!(row.first_seen, OLD + 1);
            let last = OLD + (i64::try_from(count).unwrap() - 1) * 5 * MINUTE + MINUTE;
            assert_eq!(row.last_seen, last);
        }
    }

    // One in each of many: a step stays within its own.
    for count in [0, 1, 2, 3, 4] {
        let f = periods();
        let names: Vec<String> = (0..count).map(|n| format!("sensor{n}")).collect();
        let rows: Vec<Stored> = names
            .iter()
            .flat_map(|name| observations((name, Kind::DnsName), OLD, 1))
            .collect();
        store_with_cursors(&f, &rows);
        let mut run = DaiRetentionRun::with_limits(NOON, limits);
        let steps = [vec![1; count], vec![0]].concat();
        assert_eq!(folding_steps(&f, &mut run), steps);
        assert_eq!(summaries(&f).len(), count);
    }
}

#[test]
fn a_run_folds_25_000_observations_in_a_step() {
    let f = periods();
    // Slots of their own would reach beyond the old ones.
    let first = NOON - 100 * DAY;
    let mut rows = observations(DNS_OF_A, first, 25_001);
    rows.extend(observations((A, Kind::IpActivity), OLD, 1));
    store_with_cursors(&f, &rows);
    let mut run = DaiRetentionRun::new(NOON);
    assert_eq!(folding_steps(&f, &mut run), [25_000, 1, 1, 0]);
    let limits = StepLimits::default().summaries;
    assert_eq!((limits.visited, limits.deleted), (200_000, 50_000));
}

#[test]
fn a_step_visits_and_deletes_summaries_up_to_the_limits() {
    let limits = StepLimits {
        summaries: ExpiryLimits {
            visited: 4,
            deleted: 2,
        },
        ..ONE
    };
    let kept = NOON - 90 * DAY;
    // How many summaries each step deletes, given which of them are expired in
    // the order of their keys.
    let steps_of = |expired: &[bool]| {
        let f = periods();
        // The key has a hash, so the order of the rows is known only after it.
        let mut rows: Vec<Stored> = (0..u8::try_from(expired.len()).unwrap())
            .map(|n| summary(DNS_OF_A, kept, n, None, CUSTOMER))
            .collect();
        rows.sort_unstable();
        for (row, _) in rows
            .iter_mut()
            .zip(expired)
            .filter(|(_, expired)| **expired)
        {
            let mut seen: SeenRow = tables::deserialize(&row.2).unwrap();
            seen.last_seen -= 1;
            row.2 = serialize(&seen).unwrap();
        }
        f.store_rows(&rows);
        let mut run = DaiRetentionRun::with_limits(NOON, limits);
        let mut deleted = Vec::new();
        while !matches!(run.place(), Place::Summaries(_)) {
            step(&f, &mut run);
        }
        while matches!(run.place(), Place::Summaries(_)) {
            let before = summaries(&f).len();
            assert!(!step(&f, &mut run));
            deleted.push(before - summaries(&f).len());
        }
        let left: Vec<bool> = expired.iter().map(|expired| !expired).collect();
        assert_eq!(f.are_stored(&rows), left);
        deleted
    };
    for (count, deleted) in [(0, vec![0]), (1, vec![1]), (2, vec![2, 0]), (3, vec![2, 1])] {
        assert_eq!(steps_of(&vec![true; count]), deleted, "{count} expired");
    }
    for (count, steps) in [(3, 1), (4, 2), (5, 2)] {
        let deleted = vec![0; steps];
        assert_eq!(steps_of(&vec![false; count]), deleted, "{count} kept");
    }
    // Whichever limit comes first, also both at once.
    assert_eq!(steps_of(&[true, true, false, false, true]), [2, 1]);
    assert_eq!(steps_of(&[true, false, false, false, true]), [1, 1]);
    assert_eq!(steps_of(&[true, false, false, true, true]), [2, 1]);
}

#[test]
fn a_step_visits_and_deletes_sent_times_up_to_the_limits() {
    let limits = StepLimits {
        sent: ExpiryLimits {
            visited: 4,
            deleted: 2,
        },
        ..ONE
    };
    // CUSTOMER has 90 days, and OTHER, whose rows come later, has 180.
    let start = NOON - 90 * DAY;
    let sent = |customer, n: u8, time: i64| -> Stored {
        let key = ip_sent_key(customer, "site", ip(&format!("10.1.0.{n}")), A);
        (tables::DAI_IP_SENT, key, serialize(&time).unwrap())
    };
    for (expired, steps) in [
        (&[][..], &[0][..]),
        (&[true, true, true], &[2, 1]),
        (&[true, true], &[2, 0]),
        (&[false, false, false, false, true], &[0, 1]),
        (&[true, false, false, false, true], &[1, 1]),
        (&[true, false, true, true, false, false, true], &[2, 2, 0]),
    ] {
        let f = periods();
        let mut rows: Vec<Stored> = (0..)
            .zip(expired)
            .map(|(n, expired)| sent(CUSTOMER, n, start - i64::from(*expired)))
            .collect();
        f.store_rows(&rows);
        let mut run = DaiRetentionRun::with_limits(NOON, limits);
        while !matches!(run.place(), Place::IpSent(_)) {
            step(&f, &mut run);
        }
        let mut deleted = Vec::new();
        while matches!(run.place(), Place::IpSent(_)) {
            let before = f.count(tables::DAI_IP_SENT);
            assert!(!step(&f, &mut run));
            deleted.push(before - f.count(tables::DAI_IP_SENT));
        }
        assert_eq!(deleted, steps, "{expired:?}");
        let mut left: Vec<bool> = expired.iter().map(|expired| !expired).collect();
        // The period is that of the customer of each row.
        rows.push(sent(OTHER, 0, start - 1));
        f.store_rows(&rows[expired.len()..]);
        f.retention(NOON);
        left.push(true);
        assert_eq!(f.are_stored(&rows), left);
    }
    let limits = StepLimits::default().sent;
    assert_eq!((limits.visited, limits.deleted), (100_000, 10_000));
}

#[test]
fn a_time_sent_again_between_the_scan_and_the_deletion_stays() {
    let f = periods();
    let key = ip_sent_key(CUSTOMER, "site", ip("10.1.0.1"), A);
    let old = serialize(&(NOON - 91 * DAY)).unwrap();
    f.store_rows(&[(tables::DAI_IP_SENT, key.clone(), old)]);
    let mut run = DaiRetentionRun::new(NOON);
    while !matches!(run.place(), Place::IpSent(_)) {
        step(&f, &mut run);
    }
    let stored = key.clone();
    set_sensor_rows_scanned_hook(Box::new(move |db| {
        let family = db.cf_handle(tables::DAI_IP_SENT).unwrap();
        db.put_cf(family, &stored, serialize(&NOON).unwrap())
            .unwrap();
    }));
    finish(&f, &mut run);
    assert_eq!(row::<i64>(&f, tables::DAI_IP_SENT, &key), NOON);
}

// ---- The search ----

#[test]
fn the_search_visits_old_observations_only() {
    let f = periods();
    let visited = |run: &mut DaiRetentionRun| {
        OBSERVATIONS_VISITED.set(0);
        let folded: usize = folding_steps(&f, run).iter().sum();
        assert_eq!(OBSERVATIONS_VISITED.get(), folded);
        folded
    };
    // An empty table, without and with a cursor row.
    assert_eq!(visited(&mut DaiRetentionRun::new(NOON)), 0);
    f.store_rows(&cursors_of(&observations((B, Kind::Kerberos), OLD, 1)));
    assert_eq!(visited(&mut DaiRetentionRun::new(NOON)), 0);

    // Of A, one kind with both and 1,000 new ones for each old one, one with new
    // ones only and one with old ones only, which is the last in the table.
    let limit = NOON - 7 * DAY;
    let mut rows = observations(DNS_OF_A, limit - 10 * MINUTE, 2);
    rows.extend(observations(DNS_OF_A, limit, 2_000));
    rows.extend(observations((A, Kind::DhcpLease), limit, 10));
    rows.extend(observations((A, Kind::IpActivity), OLD, 5));
    store_with_cursors(&f, &rows);
    for limits in [StepLimits::default(), ONE] {
        f.store_rows(&rows);
        let mut run = DaiRetentionRun::with_limits(NOON, limits);
        assert_eq!(visited(&mut run), 7);
        assert_eq!(observation_count(&f), 2_010);
    }
    // A second run right after the first.
    assert_eq!(visited(&mut DaiRetentionRun::new(NOON)), 0);
}

#[test]
fn the_search_passes_no_marker_of_another_sensor_or_kind() {
    let f = periods();
    let count = 2_000;
    // A kind without old observations between two that have many.
    let mut rows = observations((A, Kind::DhcpLease), OLD - 10 * DAY, count);
    rows.push(observation(DNS_OF_A, NOON, 1, None, CUSTOMER));
    rows.extend(observations((A, Kind::IpActivity), OLD - 10 * DAY, count));
    store_with_cursors(&f, &rows);
    // Returns how many observations are found, and how many entries are passed.
    let passed = |pair: (&str, Kind)| {
        let pair = pair_key(pair.0, pair.1);
        let (found, passed) =
            entries_passed(|| f.dai().old_observations(&pair, &pair, NOON, usize::MAX));
        (found.unwrap().len(), passed)
    };
    // The count works.
    let (found, entries) = passed((A, Kind::DhcpLease));
    assert_eq!(found, count);
    assert!(entries >= u64::try_from(count).unwrap(), "{entries}");
    assert_eq!(passed(DNS_OF_A), (0, 0));
    f.retention(NOON);
    assert_eq!(observation_count(&f), 1);
    assert_eq!(passed(DNS_OF_A), (0, 0));
    assert!(passed((A, Kind::IpActivity)).1 > 0);
}

#[test]
fn a_step_passes_no_marker_of_the_steps_before_it() {
    const FOLDED: usize = 200;
    const STEPS: usize = 6;
    let f = periods();
    // All of one sensor and kind, so each step leaves its markers right before
    // the rows of the next one.
    let rows = observations(DNS_OF_A, OLD - 10 * DAY, STEPS * FOLDED);
    store_with_cursors(&f, &rows);
    let limits = StepLimits {
        folded: FOLDED,
        ..ONE
    };
    let mut run = DaiRetentionRun::with_limits(NOON, limits);
    let passed: Vec<u64> = (1..=STEPS)
        .map(|n| {
            let (finished, passed) = entries_passed(|| step(&f, &mut run));
            assert!(!finished);
            assert_eq!(observation_count(&f), (STEPS - n) * FOLDED);
            passed
        })
        .collect();
    // The first step has no marker to pass. A later one that began at the first
    // row of the sensor and kind would pass those of every step before it.
    assert!(
        passed[0] >= u64::try_from(FOLDED).unwrap() - 1,
        "{passed:?}"
    );
    assert!(passed.iter().all(|count| *count <= passed[0]), "{passed:?}");
}

// ---- Failures ----

#[test]
fn a_run_goes_on_after_an_observation_that_cannot_be_read() {
    // In the first thousand of a step, and after it.
    for (broken, committed) in [(500, 0), (1_500, 1_000)] {
        for same_run in [true, false] {
            let f = periods();
            // Each has a summary of its own.
            let rows: Vec<Stored> = (0..2_000_u32)
                .map(|n| {
                    let port = format!("{n:05}");
                    let channel = DaiChannel {
                        input_port: port,
                        channel_vlan: None,
                    };
                    let slot = OLD - 90 * DAY + i64::from(n) * 5 * MINUTE;
                    observation(DNS_OF_A, slot, 1, Some(&channel), CUSTOMER)
                })
                .collect();
            store_with_cursors(&f, &rows);
            let (family, key, value) = &rows[broken];
            f.store_rows(&[(family, key.clone(), Vec::new())]);
            // Longer than the period of the summaries, which stay so.
            save_days(&f.dai(), CUSTOMER, true, 365);

            let mut run = DaiRetentionRun::new(NOON);
            // Trying again fails again and changes nothing.
            for _ in 0..2 {
                assert!(f.store.apply_dai_retention_step(&mut run).is_err());
                assert_eq!(observation_count(&f), rows.len() - committed);
                assert_eq!(summaries(&f).len(), committed);
            }
            f.store_rows(&[(family, key.clone(), value.clone())]);
            if !same_run {
                run = DaiRetentionRun::new(NOON);
            }
            OBSERVATIONS_VISITED.set(0);
            finish(&f, &mut run);
            // What was committed is not gone through again.
            assert_eq!(OBSERVATIONS_VISITED.get(), rows.len() - committed);
            assert_eq!(observation_count(&f), 0);
            let mut first: Vec<i64> = summaries(&f).iter().map(|row| row.first_seen).collect();
            first.sort_unstable();
            let expected: Vec<i64> = (0..2_000)
                .map(|n| OLD - 90 * DAY + n * 5 * MINUTE + 1)
                .collect();
            assert_eq!(first, expected);
        }
    }
}

#[test]
fn a_run_goes_on_after_another_rule_failed() {
    // A summary that cannot be read, and a conflict in the earlier form.
    let (_, summary_key, _) = summary((A, Kind::IpActivity), NOON, 200, None, CUSTOMER);
    let account = Identifier {
        kind: IdentifierKind::MachineAccount,
        value: format!("HOST$@{REALM}"),
    };
    let devices = BTreeSet::from([uuid(CUSTOMER, 200, 1), uuid(CUSTOMER, 200, 2)]);
    let conflict = serialize(&(devices, NOON, NOON)).unwrap();
    let broken: [Stored; 2] = [
        (tables::DAI_OBSERVATION_SUMMARIES, summary_key, Vec::new()),
        (
            tables::DAI_CONFLICTS,
            identifier_key(CUSTOMER, &account),
            conflict,
        ),
    ];
    for (family, key, value) in broken {
        for same_run in [true, false] {
            let f = every_row();
            let before = content(&f);
            f.store_rows(&[(family, key.clone(), value.clone())]);
            let mut run = DaiRetentionRun::with_limits(NOON, ONE);
            while f
                .store
                .apply_dai_retention_step(&mut run)
                .is_ok_and(|finished| !finished)
            {}
            assert!(f.store.apply_dai_retention_step(&mut run).is_err());
            let db = f.db();
            db.delete_cf(db.cf_handle(family).unwrap(), &key).unwrap();
            if !same_run {
                run = DaiRetentionRun::with_limits(NOON, ONE);
            }
            finish(&f, &mut run);
            assert_eq!(changes(&before, &content(&f)), EXPECTED, "{family}");
        }
    }
}

#[test]
fn a_run_whose_periods_cannot_be_read_folds_nothing() {
    let f = periods();
    store_with_cursors(&f, &observations(DNS_OF_A, OLD, 2));
    let key = customer_key(OTHER);
    let settings: DaiSettings = row(&f, tables::DAI_CUSTOMER_SETTINGS, &key);
    f.store_rows(&[(tables::DAI_CUSTOMER_SETTINGS, key.clone(), Vec::new())]);
    let mut run = DaiRetentionRun::new(NOON);
    for _ in 0..2 {
        assert!(f.store.apply_dai_retention_step(&mut run).is_err());
        assert_eq!(observation_count(&f), 2);
    }
    f.put(tables::DAI_CUSTOMER_SETTINGS, &key, &settings);
    finish(&f, &mut run);
    assert_eq!((observation_count(&f), summaries(&f).len()), (0, 1));
}
