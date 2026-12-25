//! What may happen between two steps of a run, at four places of it, and what
//! a run does while another one is under way.

use super::super::super::super::{
    Map, PrefixStep, ROWS_PER_TRANSACTION, clear_prefix_hook, observation::decode_observation_key,
    set_prefix_hook,
};
use super::*;

/// The places in a run at which the tests change something.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum At {
    /// Before the first step.
    First,
    /// Between two steps that fold.
    Folding,
    /// Between two steps that delete summaries.
    Summaries,
    /// Before the last step.
    Last,
}

const PLACES: [At; 4] = [At::First, At::Folding, At::Summaries, At::Last];
/// How many old observations [`store_history`] gives each sensor.
const OLD_SLOTS: usize = 3;

/// Returns a run at [`NOON`] whose steps do as little as possible, made up to
/// `at`.
fn run_up_to(f: &Fixture, at: At) -> DaiRetentionRun {
    let mut run = DaiRetentionRun::with_limits(NOON, ONE);
    let old = observation_count(f);
    loop {
        let is_there = match at {
            At::First => true,
            // One of the first sensor and kind is folded, and others are not.
            At::Folding => observation_count(f) < old,
            At::Summaries => matches!(run.place(), Place::Summaries(Some(_))),
            At::Last => matches!(run.place(), Place::Accounts),
        };
        if is_there {
            return run;
        }
        assert!(!step(f, &mut run), "{at:?}");
    }
}

/// Returns the start of old slot `n`.
fn old_slot(n: i64) -> i64 {
    OLD + n * 5 * MINUTE
}

/// Returns the summary of `sensor` last seen `days` days and a minute before
/// [`NOON`], which no observation of [`store_history`] is folded into.
fn aged_summary(sensor: &str, customer: u32, n: u8, days: i64) -> Stored {
    let time = NOON - days * DAY - MINUTE;
    summary((sensor, Kind::DnsName), time, n, None, customer)
}

/// Stores, for each of the sensors [`A`] and [`B`] of [`CUSTOMER`], [`D`] of
/// [`OTHER`] and [`E`] of [`LONG`], old observations that go into one summary,
/// one that is not old, and summaries of 100 and of 400 days.
fn store_history(f: &Fixture) {
    for (sensor, customer) in [(A, CUSTOMER), (B, CUSTOMER), (D, OTHER), (E, LONG)] {
        let pair = (sensor, Kind::DnsName);
        let mut rows: Vec<Stored> = (0..)
            .take(OLD_SLOTS)
            .map(|n| observation(pair, old_slot(n), 1, None, customer))
            .collect();
        rows.push(observation(pair, NOON, 1, None, customer));
        rows.push(aged_summary(sensor, customer, 2, 100));
        rows.push(aged_summary(sensor, customer, 3, 400));
        store_with_cursors(f, &rows);
    }
}

fn history() -> Fixture {
    let f = periods();
    store_history(&f);
    f
}

/// Returns the rows of the observations, the summaries and the counters.
fn observed(f: &Fixture) -> Vec<Vec<RawRow>> {
    [
        tables::DAI_OBSERVATIONS,
        tables::DAI_OBSERVATION_SUMMARIES,
        tables::DAI_COUNTERS,
    ]
    .map(|family| f.rows(family))
    .to_vec()
}

/// Returns the row the old observations of `sensor` are folded into.
fn folded(f: &Fixture, sensor: &str) -> Option<SeenRow> {
    let (family, key, _) = summary((sensor, Kind::DnsName), 0, 1, None, CUSTOMER);
    f.has(family, &key).then(|| row(f, family, &key))
}

/// Closes the store and opens it again.
fn reopened(f: Fixture) -> Fixture {
    let Fixture {
        store,
        _permit: permit,
        dirs,
    } = f;
    drop(Rc::into_inner(store).expect("nothing else holds the store"));
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    Fixture {
        store: Rc::new(store),
        _permit: permit,
        dirs,
    }
}

fn store_mut(f: &mut Fixture) -> &mut Store {
    Rc::get_mut(&mut f.store).expect("nothing else holds the store")
}

/// Returns a send of an observation of [`A`] in the slot starting at `slot`,
/// which it spans.
fn batch_of(f: &Fixture, slot: i64) -> DaiObservationBatch {
    DaiObservationBatch {
        restore_generation: f.store.dai_restore_generation().unwrap(),
        config_epoch: f.store.dai_sensor_config_epoch(A).unwrap(),
        network_digest: dai_network_digest(None).unwrap().digest,
        sensor: A.to_string(),
        kind: Kind::DnsName,
        slot_start: slot,
        slot_len_secs: 300,
        send_id: rand::random(),
        part: 0,
        part_count: 1,
        observations: vec![DaiObservation {
            first_seen: slot,
            last_seen: slot + 4 * MINUTE,
            count: 1,
            // That of `observation` with this number.
            body: dns("host1", "10.1.0.1"),
            channel: None,
        }],
        last_record_time: None,
        late_slots: Vec::new(),
        reextract_mark: None,
        lost_before: None,
        counted_from: slot,
    }
}

/// Stores the observation of [`batch_of`] at [`NOON`].
fn store_observation(f: &Fixture, slot: i64) {
    let batch = batch_of(f, slot);
    let outcome = f.store.store_dai_observations(&batch, NOON).unwrap();
    assert!(
        matches!(outcome, DaiStoreOutcome::Stored { .. }),
        "{outcome:?}"
    );
}

#[test]
fn observations_stored_during_a_run_are_kept_once() {
    let last = i64::try_from(OLD_SLOTS).unwrap() - 1;
    for at in PLACES {
        let f = history();
        let mut run = run_up_to(&f, at);
        if at == At::Folding {
            let rows = f.rows(tables::DAI_OBSERVATIONS);
            assert_eq!(rows.len(), 4 * (OLD_SLOTS + 1) - 1);
            let first = observation(DNS_OF_A, old_slot(0), 1, None, CUSTOMER);
            assert!(!f.has(first.0, &first.1));
        }
        // The first slot is folded already, unless the run is before its first
        // step, and the last one is about to be, unless it is behind the folding.
        for slot in [old_slot(0), old_slot(last), NOON] {
            store_observation(&f, slot);
            let (family, key, _) = observation(DNS_OF_A, slot, 1, None, CUSTOMER);
            // That of an old slot is in the summary, and in no other row.
            assert_eq!(f.has(family, &key), slot == NOON, "{at:?}");
        }
        finish(&f, &mut run);
        let row = folded(&f, A).unwrap();
        assert_eq!(
            (row.customer_id, row.first_seen, row.last_seen),
            (CUSTOMER, old_slot(0), old_slot(last) + 4 * MINUTE),
            "{at:?}"
        );
        // Only the new ones are left, and that of A is widened.
        assert_eq!(observation_count(&f), 4);
        let (family, key, _) = observation(DNS_OF_A, NOON, 1, None, CUSTOMER);
        let new: ObservationRow = self::row(&f, family, &key);
        assert_eq!((new.first_seen, new.last_seen), (NOON, NOON + 4 * MINUTE));
        assert_eq!(folded(&f, B).unwrap().last_seen, old_slot(last) + MINUTE);
    }
}

#[test]
fn a_customer_deleted_during_a_run_leaves_nothing_and_no_summary_appears() {
    // What a run after the deletion leaves.
    let delete = |f: &Fixture| {
        let sensors = [A.to_string(), B.to_string()];
        f.store.delete_dai_customer(CUSTOMER, &sensors).unwrap();
    };
    let f = history();
    delete(&f);
    f.retention(NOON);
    let expected = observed(&f);
    assert!(folded(&f, D).is_some());
    for at in PLACES {
        let f = history();
        let mut run = run_up_to(&f, at);
        delete(&f);
        finish(&f, &mut run);
        assert_eq!(observed(&f), expected, "{at:?}");
        assert!(summaries(&f).iter().all(|row| row.customer_id != CUSTOMER));
    }
}

/// Returns the sensors and kinds with observations but no cursor row.
fn without_cursor(f: &Fixture) -> Vec<Vec<u8>> {
    let pairs: BTreeSet<Vec<u8>> = f
        .rows(tables::DAI_OBSERVATIONS)
        .iter()
        .map(|(key, _)| {
            let (sensor, kind, ..) = decode_observation_key(key).unwrap();
            pair_key(&sensor, kind)
        })
        .collect();
    let has_none = |pair: &Vec<u8>| !f.has(tables::DAI_CURSORS, pair);
    pairs.into_iter().filter(has_none).collect()
}

/// Returns a store whose sensor [`A`] has more observations than one transaction
/// deletes, and those of a second kind.
fn many_observations() -> Fixture {
    let f = history();
    let mut rows = observations(DNS_OF_A, OLD - 10 * DAY, ROWS_PER_TRANSACTION + 1);
    rows.extend(observations((A, Kind::Kerberos), OLD, 2));
    store_with_cursors(&f, &rows);
    f
}

#[test]
fn a_run_finds_every_observation_an_interrupted_deletion_left() {
    let sensors = [A.to_string(), B.to_string()];
    let mut left = BTreeSet::new();
    // The deletion stops at its first point, at its second, and so on.
    for stop in 0_usize.. {
        let f = many_observations();
        let mut points = 0;
        set_prefix_hook(Box::new(move |_, _, _| {
            assert!(points < stop, "deletion interrupted");
            points += 1;
            false
        }));
        let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            f.store.delete_dai_customer(CUSTOMER, &sensors)
        }));
        clear_prefix_hook();
        left.insert(observation_count(&f));
        assert_eq!(without_cursor(&f), Vec::<Vec<u8>>::new(), "{stop}");
        let f = reopened(f);
        f.retention(NOON);
        // Only new ones are left.
        for (key, _) in f.rows(tables::DAI_OBSERVATIONS) {
            let (_, _, slot, ..) = decode_observation_key(&key).unwrap();
            assert_eq!(slot, NOON, "{stop}");
        }
        // Repeated, the deletion removes the rest.
        f.store.delete_dai_customer(CUSTOMER, &sensors).unwrap();
        assert!(summaries(&f).iter().all(|row| row.customer_id != CUSTOMER));
        assert_eq!(observation_count(&f), 2);
        if let Ok(deleted) = deleted {
            deleted.unwrap();
            break;
        }
    }
    // It stopped before, between and after the observations of the sensors.
    assert!(left.len() > 2, "{left:?}");
}

#[test]
fn an_observation_stored_during_a_deletion_goes_with_its_cursor() {
    let sensors = [A.to_string(), B.to_string()];
    let is_cursors = |db: &rocksdb::OptimisticTransactionDB, map: &Map<'_>| {
        std::ptr::eq(map.cf, db.cf_handle(tables::DAI_CURSORS).unwrap())
    };
    // Stored after the observations are deleted, and once the transaction that
    // deletes the cursor row has read what is left of them, which conflicts then.
    for (family, step) in [
        (tables::DAI_OBSERVATIONS, PrefixStep::Deleted),
        (tables::DAI_CURSORS, PrefixStep::Listed),
    ] {
        let f = history();
        let batch = batch_of(&f, NOON);
        let mut since_stored = None;
        set_prefix_hook(Box::new(move |db, map, at| {
            match &mut since_stored {
                None => {
                    if at == step && std::ptr::eq(map.cf, db.cf_handle(family).unwrap()) {
                        let outcome = open_dai(db).store_observations(&batch, NOON).unwrap();
                        assert!(matches!(outcome, DaiStoreOutcome::Stored { .. }));
                        since_stored = Some(0);
                    }
                }
                // The transaction that deletes the cursor row, or its repetition.
                Some(points @ 0) => {
                    assert!(is_cursors(db, map), "the cursor row is deleted next");
                    *points = 1;
                }
                // Before anything else is deleted.
                Some(_) => panic!("deletion interrupted"),
            }
            false
        }));
        let deleted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            f.store.delete_dai_customer(CUSTOMER, &sensors)
        }));
        clear_prefix_hook();
        assert!(deleted.is_err());
        assert!(!f.has(tables::DAI_CURSORS, &pair_key(A, Kind::DnsName)));
        // Those of the other sensors, whose deletion is still to come.
        assert_eq!(observation_count(&f), 3 * (OLD_SLOTS + 1), "{family}");
        assert_eq!(without_cursor(&f), Vec::<Vec<u8>>::new(), "{family}");
        f.store.delete_dai_customer(CUSTOMER, &sensors).unwrap();
        assert_eq!(observation_count(&f), 2 * (OLD_SLOTS + 1));
    }
}

/// Gives the node named `name` to `customer`, as a caller does.
fn give_node(f: &Fixture, name: &str, customer: u32) {
    let mut nodes = f.store.node_map();
    nodes.set_clock(NOON);
    let node = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap();
    let old = crate::NodeUpdate::from(node.clone());
    let mut new = crate::NodeUpdate::from(node.clone());
    new.profile.as_mut().unwrap().customer_id = customer;
    nodes.update(node.id, &old, &new).unwrap();
}

#[test]
fn a_sensor_that_moves_during_a_run_follows_the_period_of_its_new_customer() {
    for at in PLACES {
        // B moves from 90 to 365 days, and E, whose rows come after those of B,
        // from 365 to 90.
        let f = history();
        let mut run = run_up_to(&f, at);
        give_node(&f, "b", LONG);
        give_node(&f, "e", CUSTOMER);
        let of = |sensor, customer| {
            [100, 400].map(|days| {
                let n = if days == 100 { 2 } else { 3 };
                aged_summary(sensor, customer, n, days)
            })
        };
        let (of_b, of_e) = (of(B, CUSTOMER), of(E, LONG));
        let before = f.are_stored(&of_b);
        finish(&f, &mut run);
        // What of B was not deleted by then stays for its 365 days.
        assert_eq!(f.are_stored(&of_b), [before[0], false], "{at:?}");
        assert_eq!(before[0], at != At::Last, "{at:?}");
        // At the last place, the summaries are behind the run.
        assert_eq!(f.are_stored(&of_e), [at == At::Last, false], "{at:?}");
        // The observations are folded for the customer they were stored for.
        assert_eq!(folded(&f, B).unwrap().customer_id, CUSTOMER);
        assert_eq!(folded(&f, E).unwrap().customer_id, LONG);
        assert_eq!(observation_count(&f), 4);
        // The next run decides by the new customers whatever the last one left.
        f.retention(NOON);
        assert_eq!(f.are_stored(&of_b), [before[0], false]);
        assert_eq!(f.are_stored(&of_e), [false, false]);
    }
}

#[test]
fn a_period_saved_during_a_run_counts_from_the_next_run() {
    let rows = [
        aged_summary(A, CUSTOMER, 2, 100),
        aged_summary(B, CUSTOMER, 2, 100),
    ];
    // A row of a rule after the summaries, too.
    let time = NOON - 100 * DAY;
    let others = customer_rows(CUSTOMER, 7, time, date_of(time).unwrap());
    for (days, saved) in [(90, 365), (365, 90)] {
        for at in PLACES {
            let f = periods();
            save_days(&f.dai(), CUSTOMER, true, days);
            store_history(&f);
            f.store_rows(&others);
            named_device(&f, CUSTOMER, [NOON; 2]);
            store_vdi(&f, 40, time);
            let mut run = run_up_to(&f, at);
            save_days(&f.dai(), CUSTOMER, true, saved);
            finish(&f, &mut run);
            // The first step reads the periods.
            let of_run = if at == At::First { saved } else { days };
            let stays = of_run == 365;
            assert!(all(&f, &rows, stays), "{days} to {saved} days, {at:?}");
            assert!(all(&f, &others, stays), "{days} to {saved} days, {at:?}");
            let vdi = vdi_state(&f, 40);
            assert_eq!(vdi, (stays, stays), "{days} to {saved} days, {at:?}");
            f.store_rows(&rows);
            f.store_rows(&others);
            store_vdi(&f, 40, time);
            f.retention(NOON);
            assert!(all(&f, &rows, saved == 365));
            assert!(all(&f, &others, saved == 365));
            assert_eq!(vdi_state(&f, 40), (saved == 365, saved == 365));
        }
    }
}

#[test]
fn a_run_starts_again_after_a_restore() {
    let time = NOON - 100 * DAY;
    let others = customer_rows(CUSTOMER, 7, time, date_of(time).unwrap());
    // The backup has a period of 365 days, and the store one of 90 since.
    let backed_up = |fails: bool| {
        let mut f = periods();
        save_days(&f.dai(), CUSTOMER, true, 365);
        store_history(&f);
        f.store_rows(&others);
        let generation = f.rows(tables::DAI_META);
        if fails {
            // The step after the restored database is open cannot read this.
            let (key, _) = &generation[0];
            f.store_rows(&[(tables::DAI_META, key.to_vec(), Vec::new())]);
        }
        store_mut(&mut f).backup(true, 1).unwrap();
        for (key, value) in generation {
            f.store_rows(&[(tables::DAI_META, key.into(), value.into())]);
        }
        save_days(&f.dai(), CUSTOMER, true, 90);
        f
    };
    let restore = |f: &mut Fixture, fails: bool| {
        let restored = store_mut(f).restore_from_latest_backup();
        assert_eq!(restored.is_err(), fails, "{restored:?}");
        assert_eq!(
            f.dai().settings(CUSTOMER).unwrap().history_retention_days,
            365
        );
        assert_eq!(observation_count(f), 4 * (OLD_SLOTS + 1));
    };
    for fails in [false, true] {
        let mut f = backed_up(fails);
        restore(&mut f, fails);
        f.retention(NOON);
        let expected = observed(&f);
        let kept = [
            aged_summary(A, CUSTOMER, 2, 100),
            aged_summary(B, CUSTOMER, 2, 100),
        ];
        assert!(all(&f, &kept, true));
        assert!(all(&f, &others, true));
        for at in PLACES {
            let mut f = backed_up(fails);
            let mut run = run_up_to(&f, at);
            restore(&mut f, fails);
            finish(&f, &mut run);
            assert_eq!(observed(&f), expected, "{at:?}");
            assert!(all(&f, &others, true), "{at:?}");
        }

        // A finished run stays finished.
        let mut f = backed_up(fails);
        let mut run = DaiRetentionRun::new(NOON);
        finish(&f, &mut run);
        restore(&mut f, fails);
        assert!(step(&f, &mut run));
        assert_eq!(observation_count(&f), 4 * (OLD_SLOTS + 1));
    }
}

#[test]
fn a_refused_restore_does_not_start_a_run_again() {
    let mut f = history();
    let mut run = run_up_to(&f, At::Last);
    assert!(store_mut(&mut f).restore_from_latest_backup().is_err());
    assert!(step(&f, &mut run));
}

#[test]
fn a_new_run_completes_one_that_ended_with_the_store() {
    for at in PLACES {
        let f = every_row();
        let before = content(&f);
        drop(run_up_to(&f, at));
        let f = reopened(f);
        finish(&f, &mut DaiRetentionRun::with_limits(NOON, ONE));
        assert_eq!(changes(&before, &content(&f)), EXPECTED, "{at:?}");
    }
}

#[test]
fn what_becomes_old_during_a_run_is_left_to_the_next_one() {
    let f = history();
    let mut run = run_up_to(&f, At::Folding);
    // It is the time given to the run that counts, whenever its steps are made.
    let later = NOON + 7 * DAY + 5 * MINUTE;
    let new = observations(DNS_OF_A, NOON, 2);
    f.store_rows(&new);
    finish(&f, &mut run);
    assert!(all(&f, &new, true));
    f.retention(later);
    assert_eq!(f.are_stored(&new), [false, true]);
}

#[test]
fn two_runs_in_turns_leave_what_one_leaves() {
    let f = every_row();
    let before = content(&f);
    let other = StepLimits { folded: 2, ..ONE };
    let mut runs = [ONE, other].map(|limits| DaiRetentionRun::with_limits(NOON, limits));
    let mut are_finished = [false; 2];
    while are_finished != [true; 2] {
        for (run, is_finished) in runs.iter_mut().zip(&mut are_finished) {
            *is_finished = step(&f, run);
        }
    }
    assert_eq!(changes(&before, &content(&f)), EXPECTED);
}

#[test]
fn two_runs_in_two_threads_fold_and_delete_each_row_once() {
    let f = periods();
    let count = 3_000;
    let rows: Vec<Stored> = [A, B]
        .into_iter()
        .flat_map(|sensor| observations((sensor, Kind::DnsName), OLD - 10 * DAY, count))
        .collect();
    store_with_cursors(&f, &rows);
    let expired: Vec<Stored> = (0..100)
        .map(|n| summary((A, Kind::Kerberos), NOON - 91 * DAY, n, None, CUSTOMER))
        .collect();
    f.store_rows(&expired);
    // Each expired one is counted, in the transaction that deletes it.
    let pending = NOON - 31 * DAY;
    for n in 0..100 {
        f.enqueue(A, &dns(&format!("host{n}"), "10.0.0.1"), pending, pending);
    }

    let store: &Store = &f.store;
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for folded in [700, 1_100] {
            let start = &start;
            scope.spawn(move || {
                let limits = StepLimits {
                    folded,
                    summaries: ExpiryLimits {
                        visited: 7,
                        deleted: 3,
                    },
                };
                let mut run = DaiRetentionRun::with_limits(NOON, limits);
                start.wait();
                while !store.apply_dai_retention_step(&mut run).unwrap() {}
            });
        }
    });
    assert_eq!(observation_count(&f), 0);
    assert!(all(&f, &expired, false));
    let last = OLD - 10 * DAY + (i64::try_from(count).unwrap() - 1) * 5 * MINUTE + MINUTE;
    for sensor in [A, B] {
        let row = folded(&f, sensor).unwrap();
        assert_eq!((row.first_seen, row.last_seen), (OLD - 10 * DAY + 1, last));
    }
    assert_eq!(summaries(&f).len(), 2);
    assert_eq!(f.count(tables::DAI_PENDING), 0);
    let not_applied = f.counter(CUSTOMER, DaiCounterKind::NotApplied);
    assert_eq!(not_applied, 100);
}
