//! Tests of a sensor that moves to another customer: what its state starts anew
//! with, and that nothing of the earlier customer reaches the new one.

use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

use super::super::apply::{set_apply_scanned_hook, set_before_apply_commit_hook};
use super::super::device::resolver_point_key;
use super::super::observation::SendRow;
use super::super::retention::set_sensor_rows_scanned_hook;
use super::*;

mod receipt_tests;

/// The time [`C`] moves at in most tests, in the middle of a slot.
const MOVE: i64 = NOON + 31 * MINUTE;
/// The border of a move at [`MOVE`].
const BORDER: i64 = NOON + 35 * MINUTE;

/// Every way a test gives a sensor to another customer.
const VIAS: [Via; 2] = [Via::Update, Via::RemoveAndPut];

/// How a test gives a sensor to another customer.
#[derive(Clone, Copy, Debug)]
enum Via {
    /// By changing the customer of the node.
    Update,
    /// By removing the node and adding one with the same hostname.
    RemoveAndPut,
}

fn node_table(db: &OptimisticTransactionDB, time: i64) -> NodeTable<'_> {
    let mut nodes = NodeTable::open(db).unwrap();
    nodes.set_clock(time);
    nodes
}

fn node_named(db: &OptimisticTransactionDB, name: &str) -> Node {
    node_table(db, 0)
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap()
}

/// Writes the node named `name` as `edit` leaves it, at `time`.
fn edit_node(
    db: &OptimisticTransactionDB,
    name: &str,
    time: i64,
    edit: impl FnOnce(&mut NodeProfile),
) -> anyhow::Result<()> {
    let node = node_named(db, name);
    let old = crate::NodeUpdate::from(node.clone());
    let mut new = crate::NodeUpdate::from(node.clone());
    edit(new.profile.as_mut().unwrap());
    node_table(db, time).update(node.id, &old, &new).map(|_| ())
}

fn replace_node(db: &OptimisticTransactionDB, name: &str, customer: u32, time: i64) {
    let mut node = node_named(db, name);
    node_table(db, time).remove(node.id).unwrap();
    node.profile.as_mut().unwrap().customer_id = customer;
    node_table(db, time).put(&node).unwrap();
}

fn give_c_to(db: &OptimisticTransactionDB, via: Via, customer: u32, time: i64) {
    match via {
        Via::Update => edit_node(db, "c", time, |profile| profile.customer_id = customer).unwrap(),
        Via::RemoveAndPut => replace_node(db, "c", customer, time),
    }
}

/// The families the write that moves a sensor may change.
const STATE_FAMILIES: [&str; 5] = [
    super::super::super::DAI_CURSORS,
    super::super::super::DAI_SENSOR_STATE,
    super::super::super::DAI_SENSOR_KIND_RECEIPTS,
    super::super::super::DAI_SENSOR_GAPS,
    super::super::super::DAI_SENSOR_DEPARTURES,
];

impl Fixture {
    fn reopen(self) -> Self {
        let Self {
            store,
            _permit: permit,
            _dirs: (data, backup),
        } = self;
        drop(store);
        let store = Store::new(data.path(), backup.path(), None).unwrap();
        Self {
            store,
            _permit: permit,
            _dirs: (data, backup),
        }
    }

    fn db(&self) -> &OptimisticTransactionDB {
        self.store.states.db()
    }

    fn move_c(&self, customer: u32, time: i64) {
        give_c_to(self.db(), Via::Update, customer, time);
    }

    fn state_rows(&self) -> Vec<Vec<RawRow>> {
        STATE_FAMILIES.map(|family| self.rows(family)).to_vec()
    }

    /// Returns every row of the DAI families but those of [`STATE_FAMILIES`].
    fn learned(&self) -> Vec<(String, Vec<RawRow>)> {
        rocksdb::DB::list_cf(&rocksdb::Options::default(), self.db().path())
            .unwrap()
            .into_iter()
            .filter(|name| name.starts_with("dai ") && !STATE_FAMILIES.contains(&name.as_str()))
            .map(|name| {
                let rows = self.rows(&name);
                (name, rows)
            })
            .collect()
    }

    /// Fills the state of [`C`] with slots up to 12:30: a cursor, a slot
    /// confirmed out of order, marks, delays, a gap and pending observations.
    fn collect_c(&self) {
        self.cursors(&[C], at(-30));
        let mut first = self.batch(C, Kind::DnsName, at(0), vec![dns("x", at(1), at(2), 1)]);
        first.last_record_time = Some(at(4));
        first.late_slots = vec![late(Kind::DnsName, at(-20), 7 * MINUTE)];
        first.lost_before = Some(at(0));
        self.stored(&first, at(6));
        let mut second = self.batch(C, Kind::DnsName, at(25), vec![lease(at(26), None)]);
        second.last_record_time = Some(at(29));
        self.stored(&second, at(31));
        self.stored(
            &self.batch(C, Kind::DhcpLease, at(25), vec![lease(at(26), Some("pc"))]),
            at(31),
        );
        let row = self.row(C, Kind::DnsName).unwrap();
        assert_eq!(row.cursor, at(5));
        assert!(!row.confirmed.is_empty() && !row.marks.is_empty() && !row.delays.is_empty());
        assert_eq!(self.gaps(C, Kind::DnsName).len(), 1);
    }

    /// Stores a slot of [`C`] with `observations` and asserts it is stored.
    fn store_slot(&self, kind: Kind, slot: i64, observations: Vec<DaiObservation>) {
        self.stored(&self.batch(C, kind, slot, observations), slot + 6 * MINUTE);
    }

    /// Returns the times and the customer of each pending row of [`C`].
    fn pending_times(&self) -> Vec<(u32, i64, i64)> {
        self.pending()
            .into_iter()
            .map(|(_, _, _, row)| (row.customer_id, row.first_seen, row.last_seen))
            .collect()
    }

    fn summary_times(&self) -> Vec<(u32, i64, i64)> {
        self.summaries()
            .into_iter()
            .map(|row| (row.customer_id, row.first_seen, row.last_seen))
            .collect()
    }

    /// Returns the number of devices of `customer`.
    fn devices(&self, customer: u32) -> usize {
        self.rows(super::super::super::DAI_DEVICES)
            .iter()
            .filter(|(key, _)| key.starts_with(&customer_key(customer)))
            .count()
    }

    /// Asserts that every row and the state of [`C`] are as right after a move
    /// at `time` with the border `border`.
    fn assert_anew(&self, epoch: u64, time: i64, border: i64) {
        let state = self.sensor_state(C);
        assert_eq!(state.epoch, epoch);
        assert_eq!(state.first_cursor_time, Some(time));
        assert_eq!(state.last_record_time, None);
        assert_eq!(state.last_store_time, None);
        for kind in KINDS {
            if let Some(row) = self.row(C, kind) {
                assert_eq!(row, CursorRow::at(border).unwrap(), "{kind:?}");
            }
            // The gaps are those of the customers that had it before.
            for customer in [CUSTOMER, OTHER, 3] {
                let gaps = self.gaps_of(customer, C, kind);
                assert!(gaps.iter().all(|(_, end)| *end <= time), "{gaps:?}");
            }
        }
    }
}

#[test]
fn a_move_starts_the_state_anew_at_the_border() {
    let mut states = Vec::new();
    for via in VIAS {
        for (old_on, new_on) in [(true, true), (true, false), (false, true), (false, false)] {
            let f = setup();
            f.set_enabled(OTHER, true, at(-60));
            f.collect_c();
            f.set_enabled(CUSTOMER, old_on, at(30));
            f.set_enabled(OTHER, new_on, at(30));
            let epoch = f.sensor_state(C).epoch;
            assert_eq!(f.row(C, Kind::SynFingerprint), None);
            let learned = f.learned();

            give_c_to(f.db(), via, OTHER, MOVE);
            f.assert_anew(epoch + 1, MOVE, BORDER);
            assert_eq!(f.row(C, Kind::SynFingerprint), None, "{via:?}");
            // What the write does not go through, and what CUSTOMER has learned.
            assert_eq!(f.learned(), learned);
            states.push((old_on, new_on, f.state_rows()));

            let cursors = f.cursors(&[C], at(32));
            assert_eq!(cursors.entries.len(), default_kinds().len());
            for entry in &cursors.entries {
                assert_eq!((entry.cursor, entry.read_floor), (BORDER, BORDER));
                assert!(entry.reextract.is_empty(), "{entry:?}");
            }
            assert_eq!(cursors.range_days, Vec::new());
            // The first day is the one after the move.
            let days = f.cursors(&[C], at(0) + 4 * DAY).range_days;
            assert_eq!(days[0].date, date_of(MOVE).unwrap() + 1);
        }
    }
    // The way the sensor moves makes no difference.
    let (updated, replaced) = states.split_at(4);
    assert_eq!(updated, replaced);
}

#[test]
fn a_move_leaves_the_devices_and_their_history_as_they_are() {
    for via in VIAS {
        for new_on in [true, false] {
            let f = setup();
            f.set_enabled(OTHER, new_on, at(-60));
            f.collect_c();
            // The lease is applied, and the name goes on waiting.
            f.store.apply_dai_slot(C, at(25), 100, at(31)).unwrap();
            assert_eq!(f.devices(CUSTOMER), 1);
            let history = f.rows(super::super::super::DAI_DEVICE_CHANGES);
            assert_ne!(history, []);
            assert_ne!(f.rows(super::super::super::DAI_DEVICE_BINDINGS), []);
            assert_eq!(f.pending().len(), 1);
            let learned = f.learned();

            give_c_to(f.db(), via, OTHER, MOVE);
            assert_eq!(f.learned(), learned, "{via:?} {new_on}");

            // Nor does what is done with the rest afterwards change them.
            f.store.apply_dai_slot(C, at(0), 100, at(33)).unwrap();
            assert!(f.pending().is_empty(), "{:?}", f.pending());
            assert_eq!((f.devices(CUSTOMER), f.devices(OTHER)), (1, 0));
            assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), history);
        }
    }
}

#[test]
fn a_move_drops_the_range_days_that_wait() {
    let time = MOVE + 5 * DAY;
    let day = date_of(NOON).unwrap();
    for via in VIAS {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.collect_c();
        let dates = |now| -> BTreeSet<i32> {
            let days = f.cursors(&[C], now).range_days;
            days.into_iter().map(|day| day.date).collect()
        };
        assert_eq!(dates(time), (day + 1..day + 5).collect());

        give_c_to(f.db(), via, OTHER, time);
        assert_eq!(dates(time), BTreeSet::new(), "{via:?}");
        // The day of the move is not listed once it is over, either.
        assert_eq!(dates(time + 3 * DAY), [day + 6, day + 7].into());
    }
}

#[test]
fn a_move_does_no_more_work_for_more_observations() {
    // Returns the entries written and the keys stepped over by the node write.
    let work = |observations: usize| {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.collect_c();
        let batch = (0..observations)
            .map(|i| dns(&format!("host{i}"), at(6), at(7), 1))
            .collect();
        f.store_slot(Kind::DnsName, at(5), batch);
        assert_eq!(f.pending().len(), observations + 2);

        set_perf_stats(PerfStatsLevel::EnableCount);
        let mut perf = PerfContext::default();
        perf.reset();
        let sequence = f.db().latest_sequence_number();
        f.move_c(OTHER, MOVE);
        let written = f.db().latest_sequence_number() - sequence;
        let stepped = perf.metric(PerfMetric::InternalKeySkippedCount);
        assert_eq!(f.row(C, Kind::DnsName).unwrap().cursor, BORDER);
        (written, stepped)
    };
    let few = work(10);
    assert!(few.0 > 0 && few.1 > 0, "nothing was counted: {few:?}");
    assert_eq!(work(5_000), few);
}

#[test]
fn a_move_covers_the_kinds_only_one_customer_has_on() {
    let f = setup();
    // CUSTOMER has ARP on and SYN off, OTHER the other way round.
    let revision = f.dai().settings(OTHER).unwrap().revision;
    let mut kinds = DaiSettings::default().enabled_observation_kinds();
    kinds.retain(|kind| *kind != Kind::ArpPair);
    kinds.push(Kind::SynFingerprint);
    let update = DaiSettingsUpdate {
        observation_kinds: kinds,
        ..settings_update(true)
    };
    f.dai()
        .set_settings(OTHER, revision, &update, &at(-60))
        .unwrap();
    f.collect_c();
    f.move_c(OTHER, MOVE);
    assert_eq!(f.row(C, Kind::ArpPair).unwrap().cursor, BORDER);
    let kinds: Vec<Kind> = f
        .cursors(&[C], at(32))
        .entries
        .iter()
        .map(|entry| entry.kind)
        .collect();
    assert!(kinds.contains(&Kind::SynFingerprint) && !kinds.contains(&Kind::ArpPair));
    assert_eq!(f.row(C, Kind::SynFingerprint).unwrap().cursor, BORDER);
}

#[test]
fn the_border_and_the_first_day_follow_the_time_of_the_move() {
    // 00:00 UTC of the next day.
    let midnight = (i64::from(date_of(NOON).unwrap()) + 1) * DAY;
    for (time, border) in [
        (at(35), at(35)),
        (at(35) + 1, at(40)),
        (at(40) - 1, at(40)),
        (midnight - 2 * MINUTE, midnight),
        (midnight, midnight),
    ] {
        let f = setup();
        f.collect_c();
        f.move_c(OTHER, time);
        let cursors = f.cursors(&[C], time);
        assert!(cursors.entries.iter().all(|entry| entry.cursor == border));
        let days = f.cursors(&[C], time + 5 * DAY).range_days;
        assert_eq!(days[0].date, date_of(time).unwrap() + 1);
    }
}

#[test]
fn a_slot_from_before_the_border_is_not_stored() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    // The first of two parts arrives before the move, and a finished send is
    // repeated after it.
    let mut parts = f.batch(C, Kind::DnsName, at(30), vec![dns("p", at(30), at(30), 1)]);
    parts.part_count = 2;
    assert!(matches!(
        f.store(&parts, at(31)),
        DaiStoreOutcome::Staged { .. }
    ));
    let finished = f.batch(C, Kind::Kerberos, at(25), Vec::new());
    f.stored(&finished, at(31));
    f.move_c(OTHER, MOVE);

    parts.part = 1;
    let resync = DaiStoreOutcome::Resync {
        restore_generation: f.generation(),
    };
    let before = f.dump();
    assert_eq!(f.store(&parts, at(36)), resync);
    assert_eq!(f.store(&finished, at(36)), resync);
    // Counted from an old cursor, with every check value as it is now.
    for slot in [at(5), at(25), at(30)] {
        let batch = f.batch(C, Kind::DnsName, slot, vec![dns("q", slot, slot, 1)]);
        assert_eq!(f.store(&batch, at(36)), resync);
    }
    parts.config_epoch = f.sensor_state(C).epoch;
    parts.network_digest = f.batch(C, Kind::DnsName, at(30), Vec::new()).network_digest;
    assert_eq!(f.store(&parts, at(36)), resync);
    assert_eq!(f.dump(), before);

    // The slot at the border is the first one stored, and nothing is to be sent
    // again, also after a late slot of the earlier customer.
    let mut batch = f.batch(C, Kind::DnsName, BORDER, vec![dns("r", BORDER, BORDER, 1)]);
    batch.late_slots = vec![
        late(Kind::DnsName, at(20), 3 * HOUR),
        late(Kind::Kerberos, at(30), 3 * HOUR),
    ];
    let marks = f.stored(&batch, at(41));
    let slots: Vec<i64> = marks.iter().map(|mark| mark.slot_start).collect();
    assert_eq!(slots, [at(20), at(30)]);
    for entry in f.cursors(&[C], at(41)).entries {
        assert!(entry.reextract.is_empty(), "{entry:?}");
    }
    let row = f.row(C, Kind::DnsName).unwrap();
    assert_eq!(row.cursor, at(40));
    assert!(row.delays.is_empty(), "{:?}", row.delays);

    // One of its own does get both.
    let mut batch = f.batch(C, Kind::DnsName, at(40), Vec::new());
    batch.late_slots = vec![late(Kind::DnsName, BORDER, MINUTE)];
    f.stored(&batch, at(46));
    let row = f.row(C, Kind::DnsName).unwrap();
    assert_eq!(row.marks.into_keys().collect::<Vec<_>>(), [BORDER]);
    assert_eq!(row.delays.into_values().collect::<Vec<_>>(), [MINUTE]);
}

#[test]
fn a_slot_from_before_the_border_is_not_stored_with_the_new_customer_off() {
    let f = setup();
    f.set_enabled(OTHER, false, at(-60));
    f.collect_c();
    let mut parts = f.batch(C, Kind::DnsName, at(30), vec![dns("p", at(30), at(30), 1)]);
    parts.part_count = 2;
    assert!(matches!(
        f.store(&parts, at(31)),
        DaiStoreOutcome::Staged { .. }
    ));
    let finished = f.batch(C, Kind::Kerberos, at(25), Vec::new());
    f.stored(&finished, at(31));
    f.move_c(OTHER, MOVE);

    // As for every sensor of a customer that has DAI off, whatever the slot.
    let not_collected = DaiStoreOutcome::NotCollected {
        restore_generation: f.generation(),
    };
    let before = f.dump();
    parts.part = 1;
    assert_eq!(f.store(&parts, at(36)), not_collected);
    assert_eq!(f.store(&finished, at(36)), not_collected);
    for slot in [at(5), at(25), at(30)] {
        let batch = f.batch(C, Kind::DnsName, slot, vec![dns("q", slot, slot, 1)]);
        assert_eq!(f.store(&batch, at(36)), not_collected);
    }
    assert_eq!(f.dump(), before);

    // Turned on later, it still gets none of them.
    f.set_enabled(OTHER, true, at(37));
    let batch = f.batch(C, Kind::DnsName, at(30), vec![dns("q", at(30), at(30), 1)]);
    let before = f.dump();
    assert!(matches!(
        f.store(&batch, at(38)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert_eq!(f.dump(), before);
}

#[test]
fn no_row_is_set_to_a_time_before_a_border_ahead() {
    let mut with_syn = DaiSettings::default().enabled_observation_kinds();
    with_syn.push(Kind::SynFingerprint);
    // The sensor had cursor rows before the move, or gets its first ones after.
    for collected in [true, false] {
        let f = setup();
        if collected {
            f.collect_c();
        }
        f.move_c(OTHER, MOVE);
        if !collected {
            assert_eq!(f.sensor_state(C).first_cursor_time, None);
            f.cursors(&[C], at(31));
        }
        assert_eq!(f.row(C, Kind::DnsName).unwrap().read_floor, BORDER);
        f.set_enabled(OTHER, true, at(32));
        assert_eq!(f.row(C, Kind::DnsName).unwrap().read_floor, BORDER);
        let update = DaiSettingsUpdate {
            observation_kinds: with_syn.clone(),
            ..settings_update(true)
        };
        let revision = f.dai().settings(OTHER).unwrap().revision;
        f.dai()
            .set_settings(OTHER, revision, &update, &at(33))
            .unwrap();
        for kind in [Kind::DnsName, Kind::SynFingerprint] {
            let row = f.row(C, kind).unwrap();
            assert_eq!((row.cursor, row.read_floor), (BORDER, BORDER), "{kind:?}");
        }
        f.store_slot(Kind::DnsName, BORDER, vec![dns("x", BORDER, BORDER, 1)]);
        assert_eq!(f.row(C, Kind::DnsName).unwrap().cursor, at(40));

        // Past the border, turning it on moves the rows on as ever.
        f.set_enabled(OTHER, false, at(50));
        f.set_enabled(OTHER, true, at(62));
        assert_eq!(f.row(C, Kind::DnsName).unwrap().read_floor, at(62));
    }
}

#[test]
fn waiting_observations_are_applied_for_their_own_customer_only() {
    // The sensor moves before the observations are applied, after they are
    // scanned, or before the application commits.
    for (moment, new_on) in (0..3).flat_map(|moment| [(moment, true), (moment, false)]) {
        let f = setup();
        f.set_enabled(OTHER, new_on, at(-60));
        f.collect_c();
        let hook: TestHook = Box::new(|db| give_c_to(db, Via::Update, OTHER, MOVE));
        match moment {
            0 => hook(f.db()),
            1 => set_apply_scanned_hook(hook),
            _ => set_before_apply_commit_hook(hook),
        }
        assert_eq!(f.pending().len(), 2);
        for slot in [at(25), at(0)] {
            f.store.apply_dai_slot(C, slot, 100, at(33)).unwrap();
        }
        assert!(f.pending().is_empty(), "{moment}: {:?}", f.pending());
        assert_eq!(f.earliest(C, Kind::DhcpLease), None);
        assert_eq!(f.devices(OTHER), 0, "{moment} {new_on}");
        // One applied before the move stays with the earlier customer.
        assert_eq!(f.devices(CUSTOMER), usize::from(moment == 2));
        if !new_on {
            continue;
        }

        // The same lease seen for the new customer is applied to a device of it.
        let applied = f.devices(CUSTOMER);
        f.store_slot(Kind::DhcpLease, BORDER, vec![lease(at(36), Some("pc"))]);
        f.store.apply_dai_slot(C, BORDER, 100, at(41)).unwrap();
        assert_eq!((f.devices(OTHER), f.devices(CUSTOMER)), (1, applied));
    }
}

#[test]
fn summaries_of_two_customers_are_not_merged() {
    let old = at(0) + 8 * DAY;
    let of_other = (OTHER, at(36), at(37));
    let observation = || vec![dns("x", at(36), at(37), 1)];
    let moved = || {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.collect_c();
        f.clear_pending();
        f.move_c(OTHER, MOVE);
        f
    };

    // Both fold in one run.
    let f = moved();
    f.store_slot(Kind::DnsName, BORDER, observation());
    assert_eq!(f.pending_times(), [of_other]);
    f.store.dai().apply_whole_retention(old).unwrap();
    assert_eq!(
        f.summary_times(),
        [(CUSTOMER, at(26), at(26)), of_other],
        "the lease of CUSTOMER alone stays as it is"
    );
    drop(f);

    // An old slot replaces the folded summary.
    let f = moved();
    f.store.dai().apply_whole_retention(old).unwrap();
    assert!(f.summary_times().contains(&(CUSTOMER, at(1), at(2))));
    f.stored(&f.batch(C, Kind::DnsName, BORDER, observation()), old);
    assert!(f.summary_times().contains(&of_other));
    assert!(!f.summary_times().contains(&(CUSTOMER, at(1), at(2))));
    assert_eq!(f.pending_times(), [of_other]);
    drop(f);

    // An observation of the earlier customer folded late leaves it alone.
    let f = moved();
    f.stored(&f.batch(C, Kind::DnsName, BORDER, observation()), old);
    assert_eq!(f.summary_times(), [of_other]);
    f.store.dai().apply_whole_retention(old).unwrap();
    assert!(f.summary_times().contains(&of_other));
    assert!(!f.summary_times().contains(&(CUSTOMER, at(1), at(2))));
}

#[test]
fn a_row_the_earlier_customer_left_in_a_later_slot_is_replaced() {
    // The clock of the sensor was ahead of the server's at the move.
    for now in [at(41), at(0) + 8 * DAY] {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.cursors(&[C], at(-30));
        f.store_slot(Kind::DnsName, BORDER, vec![dns("x", at(35), at(39), 1)]);
        f.move_c(OTHER, MOVE);
        let observation = vec![dns("x", at(36), at(37), 1)];
        f.stored(&f.batch(C, Kind::DnsName, BORDER, observation), now);
        assert_eq!(f.pending_times(), [(OTHER, at(36), at(37))]);
        let stored: Vec<_> = f
            .observations()
            .into_iter()
            .map(|(_, _, _, row)| (row.customer_id, row.first_seen, row.last_seen))
            .chain(f.summary_times())
            .collect();
        assert_eq!(stored, [(OTHER, at(36), at(37))]);
    }
}

#[test]
fn the_collection_status_shows_nothing_from_before_the_move() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    let status = |now| f.store.dai_collection_status(OTHER, now).unwrap();
    f.move_c(OTHER, MOVE);
    let assert_none = |now| {
        let status = status(now);
        let sensor = status.sensors.iter().find(|s| s.sensor == C).unwrap();
        assert_eq!(sensor.last_record_time, None);
        assert!(sensor.cursors.iter().all(|cursor| cursor.cursor >= BORDER));
        assert!(status.catchup_gaps.is_empty(), "{:?}", status.catchup_gaps);
        status
    };
    let status_now = assert_none(at(32));
    for receipt in status_now.sites.iter().flat_map(|site| &site.receipts) {
        assert_eq!((receipt.time, &receipt.sensor), (None, &None));
    }

    // The agent goes on sending the last record time it knows.
    let mut batch = f.batch(C, Kind::DhcpLease, BORDER, vec![lease(at(36), None)]);
    batch.last_record_time = Some(at(29));
    f.stored(&batch, at(41));
    assert_none(at(41));
    let mut batch = f.batch(C, Kind::DhcpLease, at(40), Vec::new());
    batch.last_record_time = Some(at(41));
    f.stored(&batch, at(46));
    let sensors = status(at(46)).sensors;
    let sensor = sensors.iter().find(|s| s.sensor == C).unwrap();
    assert_eq!(sensor.last_record_time, Some(at(41)));
}

#[test]
fn an_evidence_gap_names_no_time_from_before_the_move() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    // The resolver point is that of a waiting observation, too.
    f.store.apply_dai_slot(C, at(-60), 1, at(31)).unwrap();
    let compared = |customer| {
        let dai = f.dai();
        let snapshot = f.db().snapshot();
        let view = dai.customer_view(&snapshot, customer).unwrap();
        dai.collections(&snapshot, &view).unwrap()[C].compared
    };
    let time_of = |customer| compared(customer).map(|(time, _)| time);
    // The cursor of the leases, whose slots before 12:25 were not sent.
    assert_eq!(time_of(CUSTOMER), Some(at(-30)));
    f.move_c(OTHER, MOVE);
    assert_eq!(time_of(OTHER), None);

    // A finished send lets the sensor count, while those of CUSTOMER still wait.
    let mut batch = f.batch(C, Kind::DhcpLease, BORDER, vec![lease(at(36), None)]);
    batch.last_record_time = Some(at(39));
    f.stored(&batch, at(41));
    assert_eq!(f.earliest(C, Kind::DnsName), Some(at(0)));
    assert_eq!(time_of(OTHER), Some(BORDER));

    // Nothing holds it back once all are applied.
    for slot in [at(0), at(25), BORDER] {
        f.store.apply_dai_slot(C, slot, 100, at(42)).unwrap();
    }
    assert_eq!(time_of(OTHER), Some(at(39)));
}

#[test]
fn no_value_of_the_earlier_customer_is_merged() {
    // In a slot of its own, in the summaries, and when retention folds.
    let old = at(0) + 8 * DAY;
    for (now, folded) in [(at(41), false), (old, false), (old, true)] {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.cursors(&[C], at(-30));
        // The clock of the sensor was ahead, so that the content, the time of the
        // message included, can be the same.
        let named = vec![lease(at(36), Some("pc"))];
        f.store_slot(Kind::DhcpLease, BORDER, named);
        if folded {
            f.store.dai().apply_whole_retention(old).unwrap();
            assert_eq!(f.summary_times(), [(CUSTOMER, at(36), at(36))]);
        }
        f.move_c(OTHER, MOVE);
        let unnamed = vec![lease(at(36), None)];
        f.stored(&f.batch(C, Kind::DhcpLease, BORDER, unnamed), now);
        let bodies: Vec<_> = f
            .pending()
            .into_iter()
            .map(|(_, _, _, row)| row)
            .chain(f.summaries())
            .map(|row| (row.customer_id, row.body))
            .chain(
                f.observations()
                    .into_iter()
                    .map(|(_, _, _, row)| (row.customer_id, row.body)),
            )
            .collect();
        let own = (OTHER, lease_body(at(36), None));
        assert_eq!(bodies, [own.clone(), own], "{now} {folded}");
    }
}

#[test]
fn a_move_back_gives_nothing_of_the_time_between() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.store_slot(Kind::DhcpLease, BORDER, vec![lease(at(36), Some("theirs"))]);
    let epoch = f.sensor_state(C).epoch;
    f.move_c(CUSTOMER, at(51));
    f.assert_anew(epoch + 1, at(51), at(55));
    let batch = f.batch(C, Kind::DhcpLease, at(40), vec![lease(at(41), None)]);
    assert!(matches!(
        f.store(&batch, at(52)),
        DaiStoreOutcome::Resync { .. }
    ));

    // What was waiting for CUSTOMER from before is still its own.
    for slot in [at(0), at(25), BORDER] {
        f.store.apply_dai_slot(C, slot, 100, at(56)).unwrap();
    }
    assert!(f.pending().is_empty(), "{:?}", f.pending());
    assert_eq!((f.devices(CUSTOMER), f.devices(OTHER)), (1, 0));
}

#[test]
fn two_moves_within_one_slot_have_one_border() {
    let f = setup();
    f.collect_c();
    let epoch = f.sensor_state(C).epoch;
    f.move_c(OTHER, MOVE);
    f.move_c(3, MOVE + MINUTE);
    f.assert_anew(epoch + 2, MOVE + MINUTE, BORDER);
    f.move_c(CUSTOMER, MOVE + 2 * MINUTE);
    f.assert_anew(epoch + 3, MOVE + 2 * MINUTE, BORDER);
    f.store_slot(Kind::DnsName, BORDER, vec![dns("x", at(36), at(36), 1)]);
}

#[test]
fn a_rename_to_a_name_another_customer_had_starts_it_anew() {
    let f = setup();
    f.cursors(&[C, GONE], at(-30));
    f.stored(&f.batch(GONE, Kind::DnsName, at(0), Vec::new()), at(6));
    let gone = node_named(f.db(), "g");
    node_table(f.db(), at(20)).remove(gone.id).unwrap();
    let epoch = f.sensor_state(GONE).epoch;
    let before_c = f.sensor_state(C).epoch;
    edit_node(f.db(), "c", MOVE, |profile| {
        profile.hostname = "g.example".to_string();
        profile.customer_id = OTHER;
    })
    .unwrap();
    assert_eq!(f.sensor_state(GONE).epoch, epoch + 1);
    assert_eq!(f.sensor_state(GONE).first_cursor_time, Some(MOVE));
    assert_eq!(f.row(GONE, Kind::DnsName).unwrap().cursor, BORDER);
    assert_eq!(f.sensor_state(C).epoch, before_c);
    drop(f);

    // A name of its own takes the history of the old one, and so is one that
    // moved, without rows.
    let f = setup();
    edit_node(f.db(), "c", MOVE, |profile| {
        profile.hostname = "new.example".to_string();
        profile.customer_id = OTHER;
    })
    .unwrap();
    let new = "piglet.new.example";
    assert_eq!(f.row(new, Kind::DnsName), None);
    let entries = f.cursors(&[new], at(32)).entries;
    assert!(!entries.is_empty() && entries.iter().all(|entry| entry.cursor == BORDER));
}

#[test]
fn a_closed_name_starts_anew_when_a_node_gives_it_again() {
    let f = setup();
    f.collect_c();
    let of_c = || {
        let mut rows = f.state_rows().concat();
        rows.retain(|(key, _)| key.starts_with(&sensor_key(C)));
        rows
    };
    let before = of_c();
    let epoch = f.sensor_state(C).epoch;
    // The write closes the old name, which no node gives after it.
    edit_node(f.db(), "c", MOVE - 10 * MINUTE, |profile| {
        profile.hostname = "new.example".to_string();
        profile.customer_id = OTHER;
    })
    .unwrap();
    assert_eq!(of_c(), before);

    // The closed time belongs to nobody, so the earlier customer doesn't go on
    // from where it was.
    node_table(f.db(), MOVE)
        .put(&node("again", CUSTOMER, "c.example"))
        .unwrap();
    f.assert_anew(epoch + 1, MOVE, BORDER);
}

#[test]
fn only_a_move_changes_the_state() {
    let f = setup();
    f.collect_c();
    let before = f.state_rows();
    edit_node(f.db(), "c", MOVE, |profile| {
        profile.description = "moved to another rack".to_string();
    })
    .unwrap();
    assert_eq!(f.state_rows(), before);
    // Removed, and added again for the same customer.
    replace_node(f.db(), "c", CUSTOMER, MOVE);
    assert_eq!(f.state_rows(), before);
    // Renamed for the same customer, and back.
    edit_node(f.db(), "c", MOVE, |profile| {
        profile.hostname = "c2.example".to_string();
    })
    .unwrap();
    assert_eq!(f.sensor_state(C).removed, Some(MOVE));
    edit_node(f.db(), "c", MOVE, |profile| {
        profile.hostname = "c.example".to_string();
    })
    .unwrap();
    assert_eq!(f.state_rows(), before);
    // A new name.
    node_table(f.db(), MOVE)
        .put(&node("n", OTHER, "n.example"))
        .unwrap();
    assert_eq!(f.state_rows(), before);
    // A removal alone leaves its time, and nothing else, until the node is back.
    let id = node_named(f.db(), "c").id;
    node_table(f.db(), MOVE).remove(id).unwrap();
    assert_ne!(f.state_rows(), before);
    let state = f.sensor_state(C);
    assert_eq!(state.removed, Some(MOVE));
    let dai = f.dai();
    let without = SensorState {
        removed: None,
        ..state
    };
    let put = |state: &SensorState| dai.write(|txn| dai.put_sensor_state(txn, C, state));
    put(&without).unwrap();
    assert_eq!(f.state_rows(), before);
    put(&SensorState {
        removed: Some(MOVE),
        ..without
    })
    .unwrap();
    node_table(f.db(), at(60))
        .put(&node("c", CUSTOMER, "c.example"))
        .unwrap();
    assert_eq!(f.state_rows(), before);
}

/// A send that finishes before the removal commits is in the state it leaves.
#[test]
fn a_removal_racing_a_store_keeps_both() {
    let f = setup();
    f.cursors(&[C], at(0));
    let mut batch = f.batch(C, Kind::DhcpLease, at(0), Vec::new());
    batch.last_record_time = Some(at(4));
    let attempts = std::cell::Cell::new(0);
    let id = node_named(f.db(), "c").id;
    let mut nodes = node_table(f.db(), MOVE);
    nodes.set_before_commit_hook(Some(Box::new(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            f.stored(&batch, at(6));
        }
        Ok(())
    })));
    nodes.remove(id).unwrap();
    assert_eq!(attempts.get(), 2);
    let state = f.sensor_state(C);
    assert_eq!(state.last_record_time, Some(at(4)));
    assert_eq!(state.removed, Some(MOVE));
}

#[test]
fn a_node_write_that_does_not_commit_changes_nothing() {
    let f = setup();
    f.collect_c();
    let before = f.dump();
    // Refused, as the hostname is in use.
    let refused = edit_node(f.db(), "c", MOVE, |profile| {
        profile.customer_id = OTHER;
        profile.hostname = "a.example".to_string();
    });
    assert!(refused.is_err());
    assert_eq!(f.dump(), before);

    // Failed before the commit.
    let node = node_named(f.db(), "c");
    let old = crate::NodeUpdate::from(node.clone());
    let mut new = crate::NodeUpdate::from(node.clone());
    new.profile.as_mut().unwrap().customer_id = OTHER;
    let mut nodes = node_table(f.db(), MOVE);
    nodes.set_before_commit_hook(Some(Box::new(|| anyhow::bail!("the disk is full"))));
    assert!(nodes.update(node.id, &old, &new).is_err());
    assert_eq!(f.dump(), before);
    assert!(nodes.remove(node.id).is_err());
    assert_eq!(f.dump(), before);
}

/// A write that is refused while the data of a customer is being deleted leaves the
/// gaps as they were, whether the customer would lose the sensor or get it.
#[test]
fn a_node_write_refused_for_a_deletion_changes_nothing() {
    for deleted in [CUSTOMER, OTHER] {
        for closes in [false, true] {
            let f = setup();
            f.set_enabled(OTHER, true, at(-60));
            f.collect_c();
            f.create_job(deleted);
            let before = f.dump();
            let give = |time| {
                edit_node(f.db(), "c", time, |profile| {
                    profile.customer_id = OTHER;
                    if closes {
                        profile.hostname = "new.example".to_string();
                    }
                })
            };
            let error = give(MOVE).unwrap_err();
            assert!(error.is::<crate::CustomerDeletionInProgress>(), "{error:#}");
            assert_eq!(f.dump(), before, "{deleted} {closes}");

            // Once the deletion is finished, the same write is accepted.
            f.finish_job(deleted);
            give(MOVE + MINUTE).unwrap();
            assert_eq!(
                f.gaps(C, Kind::DhcpLease),
                [(at(-30) + 1, MOVE + MINUTE)],
                "{deleted} {closes}"
            );
        }
    }
}

#[test]
fn a_node_insertion_that_does_not_commit_changes_nothing() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    let epoch = f.sensor_state(C).epoch;
    let removed = node_named(f.db(), "c");
    node_table(f.db(), at(20)).remove(removed.id).unwrap();
    let history = || f.rows(super::super::super::SENSOR_CUSTOMERS);
    let before = (history(), f.state_rows(), f.learned());
    assert_ne!(before.0, []);
    let new = node("again", OTHER, "c.example");
    // Earlier than the one that succeeds, so that its time would show.
    let failed_at = MOVE - 10 * MINUTE;

    // Refused, as the hostname of the draft is in use.
    let mut refused = new.clone();
    let mut draft = refused.profile.clone().unwrap();
    draft.hostname = "a.example".to_string();
    refused.profile_draft = Some(draft);
    let error = node_table(f.db(), failed_at).put(&refused).unwrap_err();
    assert!(error.to_string().contains("already in use"), "{error:#}");
    assert_eq!((history(), f.state_rows(), f.learned()), before);

    // Failed before the commit.
    let mut nodes = node_table(f.db(), failed_at);
    nodes.set_before_commit_hook(Some(Box::new(|| anyhow::bail!("the disk is full"))));
    let error = nodes.put(&new).unwrap_err();
    assert!(error.to_string().contains("the disk is full"), "{error:#}");
    assert_eq!((history(), f.state_rows(), f.learned()), before);

    // One that commits starts the state anew, once.
    node_table(f.db(), MOVE).put(&new).unwrap();
    f.assert_anew(epoch + 1, MOVE, BORDER);
    assert_ne!(history(), before.0);
    assert_eq!(f.learned(), before.2);
}

#[test]
fn deleting_a_customer_keeps_the_summaries_of_the_next_one() {
    // Neither the caller nor a site names C, or the caller does.
    for names in [vec![], vec![C.to_string()]] {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.collect_c();
        f.move_c(OTHER, MOVE);
        f.store_slot(Kind::DnsName, BORDER, vec![dns("b", at(36), at(37), 1)]);
        // Retention makes the summaries of both.
        let later = at(0) + 8 * DAY;
        f.store.dai().apply_whole_retention(later).unwrap();
        assert_eq!(f.observations().len(), 0);
        let summaries_of = |customer| {
            let mut rows = f.rows(super::super::super::DAI_OBSERVATION_SUMMARIES);
            rows.retain(|(_, value)| {
                let row: SeenRow = super::super::super::deserialize(value).unwrap();
                row.customer_id == customer
            });
            rows
        };
        assert_ne!(summaries_of(CUSTOMER), []);
        let kept = summaries_of(OTHER);
        assert_eq!(kept.len(), 1);

        f.store.delete_dai_customer(CUSTOMER, &names).unwrap();
        assert_eq!(summaries_of(CUSTOMER), []);
        assert_eq!(summaries_of(OTHER), kept);
        assert_eq!(f.summary_times(), [(OTHER, at(36), at(37))]);
    }
}

#[test]
fn deleting_a_customer_removes_what_waits_of_a_moved_sensor() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    // A summary of CUSTOMER, and a resolver point at its earliest slot.
    let old = at(0) - 8 * DAY;
    f.stored(
        &f.batch(C, Kind::Kerberos, old, vec![kerberos(old, old)]),
        at(31),
    );
    f.store.apply_dai_slot(C, at(-60), 1, at(31)).unwrap();
    f.move_c(OTHER, MOVE);
    f.store_slot(Kind::DnsName, BORDER, vec![dns("x", at(36), at(36), 1)]);
    f.store_slot(Kind::DnsName, at(40), vec![dns("y", at(41), at(41), 1)]);
    let point = || -> Option<i64> {
        let dai = f.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.resolver_points, &resolver_point_key(C)))
            .unwrap()
            .unwrap()
    };
    assert_eq!(point(), Some(old));
    assert_eq!(f.summary_times(), [(CUSTOMER, old, old)]);

    // Neither the caller nor a site names C.
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(
        f.pending_times(),
        [(OTHER, at(36), at(36)), (OTHER, at(41), at(41))]
    );
    assert_eq!(f.summary_times(), []);
    assert_eq!(f.earliest(C, Kind::Kerberos), None);
    assert_eq!(f.earliest(C, Kind::DhcpLease), None);
    assert_eq!(f.earliest(C, Kind::DnsName), Some(BORDER));
    assert_eq!(point(), Some(BORDER));
    // Nor does retention make a summary of it later.
    f.store
        .dai()
        .apply_whole_retention(at(0) + 8 * DAY)
        .unwrap();
    assert!(
        f.summary_times()
            .iter()
            .all(|(customer, ..)| *customer == OTHER)
    );
    assert_eq!(f.summary_times().len(), 2);
}

#[test]
fn a_restore_moves_no_cursor_before_the_border() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    for slot in [BORDER, at(40), at(45)] {
        f.store_slot(Kind::DnsName, slot, Vec::new());
    }
    assert_eq!(f.row(C, Kind::DnsName).unwrap().cursor, at(50));
    f.dai().after_restore(at(60)).unwrap();
    for entry in f.cursors(&[C], at(60)).entries {
        assert_eq!((entry.cursor, entry.read_floor), (BORDER, BORDER));
    }
}

#[test]
fn collecting_for_one_customer_leaves_the_gaps_of_the_other() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    f.move_c(OTHER, MOVE);
    let rows_of = |customer| {
        let mut rows = f.rows(super::super::super::DAI_SENSOR_GAPS);
        rows.retain(|(key, _)| key.starts_with(&customer_key(customer)));
        rows
    };
    // The skipped range of the names, and the leases that were not sent.
    let earlier = rows_of(CUSTOMER);
    assert_eq!(f.gaps(C, Kind::DnsName), [(at(-30), at(0))]);
    assert_eq!(f.gaps(C, Kind::DhcpLease), [(at(-30) + 1, MOVE)]);
    let skipped = |customer| f.counter(customer, DaiCounterKind::SkippedByCatchup, at(66));
    let counted = skipped(CUSTOMER);

    // Skipped, and sent after all in part.
    let mut batch = f.batch(C, Kind::DhcpLease, at(60), Vec::new());
    batch.lost_before = Some(at(60));
    f.stored(&batch, at(66));
    assert_eq!(f.gaps_of(OTHER, C, Kind::DhcpLease), [(BORDER, at(60))]);
    f.stored(&f.batch(C, Kind::DhcpLease, at(45), Vec::new()), at(66));
    assert_eq!(
        f.gaps_of(OTHER, C, Kind::DhcpLease),
        [(BORDER, at(45)), (at(50), at(60))]
    );
    assert_eq!(rows_of(CUSTOMER), earlier);
    assert_eq!((skipped(CUSTOMER), skipped(OTHER)), (counted, 5));

    // Back, and skipped again.
    f.move_c(CUSTOMER, at(70));
    let own = f.gaps(C, Kind::DhcpLease);
    let of_other = rows_of(OTHER);
    let mut batch = f.batch(C, Kind::DhcpLease, at(90), Vec::new());
    batch.lost_before = Some(at(80));
    f.stored(&batch, at(96));
    assert_eq!(own, [(at(-30) + 1, MOVE)]);
    assert_eq!(
        f.gaps(C, Kind::DhcpLease),
        [(at(-30) + 1, MOVE), (at(70), at(80))]
    );
    assert_eq!(rows_of(OTHER), of_other);
}

/// What is stored or applied before the node write commits is not missing.
#[test]
fn a_move_racing_a_store_or_an_application_writes_the_gap_of_the_last_state() {
    for applies in [true, false] {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.cursors(&[C], at(0));
        for kind in [Kind::DhcpLease, Kind::Kerberos, Kind::Ntlm] {
            for slot in [at(0), at(5)] {
                f.store_slot(kind, slot, Vec::new());
            }
        }
        let mut last = f.batch(C, Kind::Ntlm, at(10), Vec::new());
        last.last_record_time = Some(at(30));
        f.stored(&last, at(16));
        f.store_slot(Kind::Kerberos, at(10), Vec::new());
        // The slot is sent, or the lease in it waits, until the write is about to
        // commit.
        let observations = if applies {
            vec![lease(at(11), Some("pc"))]
        } else {
            Vec::new()
        };
        let batch = f.batch(C, Kind::DhcpLease, at(10), observations);
        if applies {
            f.stored(&batch, at(16));
        }
        let node = node_named(f.db(), "c");
        let old = crate::NodeUpdate::from(node.clone());
        let mut new = crate::NodeUpdate::from(node.clone());
        new.profile.as_mut().unwrap().customer_id = OTHER;
        let attempts = std::cell::Cell::new(0);
        let mut nodes = node_table(f.db(), MOVE);
        nodes.set_before_commit_hook(Some(Box::new(|| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                if applies {
                    f.store.apply_dai_slot(C, at(10), 100, at(31)).unwrap();
                } else {
                    f.stored(&batch, at(31));
                }
            }
            Ok(())
        })));
        nodes.update(node.id, &old, &new).unwrap();
        assert_eq!(attempts.get(), 2, "{applies}");
        // The cursor of all three, of which O5 decides no gap.
        let start = at(15);
        for kind in [Kind::DhcpLease, Kind::Kerberos] {
            assert_eq!(f.gaps(C, kind), [(start + 1, MOVE)], "{applies} {kind:?}");
        }
        assert_eq!(f.gaps(C, Kind::Ntlm), [], "{applies}");
    }
}

#[test]
fn a_store_and_a_cursor_read_racing_a_move_follow_it() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    let batch = f.batch(C, Kind::DnsName, at(5), vec![dns("z", at(6), at(6), 1)]);
    set_before_commit_hook(Box::new(|db| give_c_to(db, Via::Update, OTHER, MOVE)));
    assert!(matches!(
        f.store(&batch, at(31)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert_eq!(
        f.row(C, Kind::DnsName),
        Some(CursorRow::at(BORDER).unwrap())
    );
    drop(f);

    let f = setup();
    set_before_commit_hook(Box::new(|db| give_c_to(db, Via::Update, OTHER, MOVE)));
    let entries = f.cursors(&[C], at(30)).entries;
    assert!(!entries.is_empty() && entries.iter().all(|entry| entry.cursor == BORDER));
    assert_eq!(f.sensor_state(C).first_cursor_time, Some(MOVE));
}

/// A write that only closes the name starts no state anew, but a store that began
/// before it conflicts all the same, and adds nothing to what the customer lost.
#[test]
fn a_store_racing_the_close_of_a_name_follows_it() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    let states = || {
        let mut rows = f.rows(super::super::super::DAI_SENSOR_STATE);
        rows.retain(|(key, _)| **key == *sensor_key(C));
        rows
    };
    let state = states();
    let cursor = f.row(C, Kind::DhcpLease);
    let batch = f.batch(C, Kind::DhcpLease, at(-30), Vec::new());
    set_before_commit_hook(Box::new(|db| {
        edit_node(db, "c", MOVE, |profile| {
            profile.customer_id = OTHER;
            profile.hostname = "new.example".to_string();
        })
        .unwrap();
    }));
    assert!(matches!(
        f.store(&batch, at(31)),
        DaiStoreOutcome::NotCollected { .. }
    ));
    assert_eq!(states(), state);
    assert_eq!(f.row(C, Kind::DhcpLease), cursor);
    assert_eq!(f.gaps(C, Kind::DhcpLease), [(at(-30) + 1, MOVE)]);
}

// ---- The sends of a deleted customer ----

fn deletion_result(
    status: crate::CustomerDataDeletionStatus,
) -> crate::CustomerDataDeletionServiceResult {
    crate::CustomerDataDeletionServiceResult {
        service: crate::CustomerDataDeletionService::Review,
        host_fqdns: vec!["review.example".to_string()],
        status,
        requested_at: 1,
        completed_at: None,
        error: None,
    }
}

impl Fixture {
    fn create_job(&self, customer: u32) {
        let result = deletion_result(crate::CustomerDataDeletionStatus::InProgress);
        self.store
            .create_customer_data_deletion_job(&crate::CustomerDataDeletionJob::new(
                customer,
                vec![result],
            ))
            .unwrap();
    }

    fn finish_job(&self, customer: u32) {
        let result = deletion_result(crate::CustomerDataDeletionStatus::Succeeded);
        self.store
            .customer_data_deletion_map()
            .update_service(customer, &result)
            .unwrap();
    }

    /// Returns part `part` of the send `send_id` of three parts of `sensor`,
    /// counted under the state the sensor has now.
    fn part_of(&self, sensor: &str, slot: i64, send_id: u64, part: u32) -> DaiObservationBatch {
        let name = format!("p{part}");
        let observations = vec![dns(&name, slot, slot, 1)];
        let mut batch = self.batch(sensor, Kind::DnsName, slot, observations);
        batch.send_id = send_id;
        batch.part = part;
        batch.part_count = 3;
        batch
    }

    /// Begins the send `send_id` of [`C`] at `time` with two of its three parts.
    fn begin(&self, slot: i64, send_id: u64, time: i64) {
        for (part, time) in [(0, time), (2, time + DAY / 2)] {
            let outcome = self.store(&self.part_of(C, slot, send_id, part), time);
            assert!(
                matches!(outcome, DaiStoreOutcome::Staged { .. }),
                "{outcome:?}"
            );
        }
    }

    /// Stores the last part of a send that [`begin`](Self::begin) began.
    fn finish(&self, slot: i64, send_id: u64) {
        let before = self.observations().len();
        self.stored(&self.part_of(C, slot, send_id, 1), slot + 6 * MINUTE);
        assert_eq!(self.observations().len(), before + 3);
    }

    /// Returns the ID of each send of [`C`] with the indices of its stored parts.
    fn sends(&self) -> Vec<(u64, Vec<u32>)> {
        let prefix = sensor_key(C);
        let parts = self.rows(super::super::super::DAI_SEND_PARTS);
        let mut left = parts.len();
        let mut sends: Vec<(u64, Vec<u32>)> = self
            .rows(super::super::super::DAI_SLOT_SENDS)
            .into_iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| {
                let id = u64::from_be_bytes(*key.last_chunk().unwrap());
                let parts: Vec<u32> = parts
                    .iter()
                    .filter(|(part, _)| part.starts_with(&key))
                    .map(|(part, _)| u32::from_be_bytes(*part.last_chunk().unwrap()))
                    .collect();
                left -= parts.len();
                (id, parts)
            })
            .collect();
        assert_eq!(left, 0, "a part without its send");
        sends.sort_unstable();
        sends
    }

    fn delete_dai(&self, customer: u32) {
        self.store.delete_dai_customer(customer, &[]).unwrap();
    }
}

/// A store in which `first` has [`C`], both customers have device identification
/// on, and [`C`] was collected up to [`NOON`].
fn setup_for(first: u32) -> Fixture {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    if first != CUSTOMER {
        // Before anything was collected.
        f.move_c(first, at(-60));
    }
    f.cursors(&[C], at(0));
    f
}

/// The two parts [`Fixture::begin`] stores.
fn begun(ids: &[u64]) -> Vec<(u64, Vec<u32>)> {
    ids.iter().map(|id| (*id, vec![0, 2])).collect()
}

#[test]
fn deleting_an_earlier_customer_removes_its_unfinished_sends_only() {
    for (first, second) in [(CUSTOMER, OTHER), (OTHER, CUSTOMER)] {
        for via in VIAS {
            let f = setup_for(first);
            f.begin(at(0), 1, at(6));
            // Just before the move, and at the moment of it and just after it by
            // the clock, although for a slot from before it.
            f.begin(at(5), 2, MOVE - 1);
            f.begin(at(10), 3, MOVE);
            f.begin(at(15), 4, MOVE + 1);
            // One that is finished.
            let mut finished = f.batch(C, Kind::DnsName, at(20), Vec::new());
            finished.send_id = 5;
            f.stored(&finished, at(26));
            give_c_to(f.db(), via, second, MOVE);
            f.cursors(&[C], at(32));
            f.begin(BORDER, 6, at(41));

            let mut expected = begun(&[1, 2, 3, 4, 6]);
            expected.insert(4, (5, Vec::new()));
            assert_eq!(f.sends(), expected);
            f.create_job(first);
            f.delete_dai(first);
            expected.drain(..2);
            assert_eq!(f.sends(), expected, "{first} {via:?}");

            // Made again, it changes nothing.
            let rows = f.dump();
            f.delete_dai(first);
            assert_eq!(f.dump(), rows);
            f.finish(BORDER, 6);
        }
    }
}

#[test]
fn deleting_the_customer_a_sensor_has_now_removes_all_its_sends() {
    let f = setup_for(CUSTOMER);
    f.begin(at(0), 1, at(6));
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.begin(BORDER, 2, at(41));
    f.create_job(OTHER);
    f.delete_dai(OTHER);
    assert_eq!(f.sends(), []);
}

#[test]
fn a_sensor_that_came_back_has_the_sends_of_both_its_periods_removed() {
    for via in VIAS {
        check_a_sensor_that_came_back(via);
    }
}

fn check_a_sensor_that_came_back(via: Via) {
    // The slots begin after each move, 10 minutes apart.
    let moves = [(at(11), OTHER), (at(21), CUSTOMER), (at(31), OTHER)];
    let sends = [(at(0), 1), (at(15), 2), (at(25), 3), (at(35), 4)];
    let collect = |moves: &[(i64, u32)]| {
        let f = setup_for(CUSTOMER);
        let (slot, id) = sends[0];
        f.begin(slot, id, slot + 6 * MINUTE);
        for (&(time, customer), &(slot, id)) in moves.iter().zip(&sends[1..]) {
            give_c_to(f.db(), via, customer, time);
            f.cursors(&[C], time);
            f.begin(slot, id, slot + 5 * MINUTE);
        }
        f
    };

    // CUSTOMER had it twice, and OTHER has it now.
    let f = collect(&moves);
    f.create_job(CUSTOMER);
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[2, 4]), "{via:?}");
    f.finish(at(35), 4);
    drop(f);

    // It is back at CUSTOMER, and OTHER is deleted.
    let f = collect(&moves[..2]);
    f.create_job(OTHER);
    f.delete_dai(OTHER);
    assert_eq!(f.sends(), begun(&[1, 3]), "{via:?}");
    f.finish(at(25), 3);
    drop(f);

    // It is back at CUSTOMER, which is deleted: no other customer has it.
    let f = collect(&moves[..2]);
    f.create_job(CUSTOMER);
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), [], "{via:?}");
}

#[test]
fn a_sensor_no_node_gives_any_more_loses_the_sends_of_the_customer() {
    let remove_c = |f: &Fixture| {
        let id = node_named(f.db(), "c").id;
        node_table(f.db(), at(50)).remove(id).unwrap();
    };

    // It was the customer's last. Neither the caller nor a site names it.
    let f = setup_for(CUSTOMER);
    f.begin(at(0), 1, at(6));
    f.stored(&f.batch(C, Kind::DnsName, at(5), Vec::new()), at(11));
    remove_c(&f);
    f.create_job(CUSTOMER);
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), []);
    drop(f);

    // It was another's last, which can add its node again and go on.
    let f = setup_for(CUSTOMER);
    f.begin(at(0), 1, at(6));
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.begin(BORDER, 2, at(41));
    let node = node_named(f.db(), "c");
    remove_c(&f);
    f.create_job(CUSTOMER);
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[2]));
    node_table(f.db(), at(51)).put(&node).unwrap();
    f.finish(BORDER, 2);
}

#[test]
fn without_a_job_the_sends_of_a_moved_sensor_stay() {
    let f = setup_for(CUSTOMER);
    f.begin(at(0), 1, at(6));
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.begin(BORDER, 2, at(41));
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[1, 2]));
}

#[test]
fn an_open_period_of_a_finished_job_removes_no_send_of_a_later_customer() {
    for via in VIAS {
        let f = setup_for(CUSTOMER);
        f.create_job(CUSTOMER);
        f.delete_dai(CUSTOMER);
        f.finish_job(CUSTOMER);
        give_c_to(f.db(), via, OTHER, MOVE);
        f.cursors(&[C], at(32));
        f.begin(BORDER, 1, at(41));
        f.delete_dai(CUSTOMER);
        assert_eq!(f.sends(), begun(&[1]), "{via:?}");

        // Nor can the job be taken up again, which would use that period.
        let jobs = f.store.customer_data_deletion_map();
        let result = deletion_result(crate::CustomerDataDeletionStatus::InProgress);
        let error = jobs.update_service(CUSTOMER, &result).unwrap_err();
        assert!(error.is::<crate::CustomerDeletionFinished>(), "{error:#}");
        f.delete_dai(CUSTOMER);
        assert_eq!(f.sends(), begun(&[1]), "{via:?}");

        // Nor if no node gives the sensor by then.
        let node = node_named(f.db(), "c");
        node_table(f.db(), at(50)).remove(node.id).unwrap();
        f.delete_dai(CUSTOMER);
        assert_eq!(f.sends(), begun(&[1]), "{via:?}");
        node_table(f.db(), at(51)).put(&node).unwrap();
        f.finish(BORDER, 1);
    }
}

#[test]
fn a_deletion_checks_each_send_again_and_can_be_interrupted() {
    for via in VIAS {
        check_an_interrupted_deletion(via);
    }
}

fn check_an_interrupted_deletion(via: Via) {
    let f = setup_for(CUSTOMER);
    for id in 1..=3 {
        f.begin(at(0), id, at(6));
    }
    give_c_to(f.db(), via, OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.begin(BORDER, 4, at(41));
    f.create_job(CUSTOMER);

    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        set_sensor_rows_scanned_hook(Box::new(|_| panic!("deletion interrupted")));
        f.delete_dai(CUSTOMER);
    }));
    assert!(interrupted.is_err());
    assert_eq!(f.sends(), begun(&[1, 2, 3, 4]), "{via:?}");

    // Between the scan and the transactions, send 1 is finished, 2 begins anew
    // in the time of OTHER, and 3 goes.
    set_sensor_rows_scanned_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        for (key, value) in dai
            .scan_rows(&dai.slot_sends, &sensor_key(C), |_, _| Ok(true))
            .unwrap()
        {
            let mut row: SendRow = super::super::super::deserialize(&value).unwrap();
            match u64::from_be_bytes(*key.last_chunk().unwrap()) {
                1 => row.finished = true,
                2 => row.created = MOVE,
                3 => {
                    dai.write(|txn| dai.discard_send(txn, &key, &row)).unwrap();
                    continue;
                }
                _ => continue,
            }
            dai.write(|txn| Dai::put_row(txn, &dai.slot_sends, &key, &row))
                .unwrap();
        }
    }));
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[1, 2, 4]), "{via:?}");
}

#[test]
fn a_deletion_interrupted_halfway_and_made_again_leaves_the_same_rows() {
    for via in VIAS {
        check_a_deletion_made_again(via);
    }
}

fn check_a_deletion_made_again(via: Via) {
    let prepared = || {
        let f = setup_for(CUSTOMER);
        for id in 1..=3 {
            f.begin(at(0), id, at(6));
        }
        give_c_to(f.db(), via, OTHER, MOVE);
        f.cursors(&[C], at(32));
        f.begin(BORDER, 4, at(41));
        f.create_job(CUSTOMER);
        f
    };
    // Each store draws values of its own, so not every row is the same in two.
    let left = |f: &Fixture| {
        let counts: Vec<usize> = f.dump().iter().map(Vec::len).collect();
        let parts = f.rows(super::super::super::DAI_SEND_PARTS);
        (counts, f.sends(), parts)
    };
    let f = prepared();
    f.delete_dai(CUSTOMER);
    let uninterrupted = left(&f);
    drop(f);

    // It stops after one of the sends was deleted.
    let f = prepared();
    set_sensor_rows_scanned_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        let sends = dai
            .scan_rows(&dai.slot_sends, &sensor_key(C), |_, _| Ok(true))
            .unwrap();
        let (key, value) = sends.first().unwrap();
        let row: SendRow = super::super::super::deserialize(value).unwrap();
        dai.write(|txn| dai.discard_send(txn, key, &row)).unwrap();
        panic!("deletion interrupted");
    }));
    let interrupted =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.delete_dai(CUSTOMER)));
    assert!(interrupted.is_err());
    assert_eq!(f.sends(), begun(&[2, 3, 4]), "{via:?}");

    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[4]));
    assert_eq!(left(&f), uninterrupted, "{via:?}");
    f.finish(BORDER, 4);
}

#[test]
fn a_deletion_made_again_after_the_history_was_cleared_removes_no_send_of_another() {
    let f = setup_for(CUSTOMER);
    f.begin(at(0), 1, at(6));
    f.create_job(CUSTOMER);
    f.delete_dai(CUSTOMER);
    f.store
        .sensor_customers_map()
        .forget_customer(CUSTOMER)
        .unwrap();

    // The sensor cannot get to another customer while the job is unfinished, so
    // the open period of the job covers no send of one.
    let old = node_named(f.db(), "c");
    let mut new = old.clone();
    new.profile.as_mut().unwrap().customer_id = OTHER;
    let move_at =
        |time| node_table(f.db(), time).update(old.id, &old.clone().into(), &new.clone().into());
    let error = move_at(MOVE).unwrap_err();
    assert!(error.is::<crate::CustomerDeletionInProgress>(), "{error:#}");
    f.delete_dai(CUSTOMER);
    f.finish_job(CUSTOMER);

    move_at(MOVE).unwrap();
    f.cursors(&[C], at(32));
    f.begin(BORDER, 2, at(41));
    f.delete_dai(CUSTOMER);
    assert_eq!(f.sends(), begun(&[2]));
    f.finish(BORDER, 2);
}

#[test]
fn a_restore_mark_keeps_loss_once_and_assignment_starts_anew() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    let epoch = f.sensor_state(C).epoch;
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, C, Some(MOVE))
        })
        .unwrap();
    let gaps = f.rows(super::super::super::DAI_SENSOR_GAPS);
    let departures = f.rows(super::super::super::DAI_SENSOR_DEPARTURES);
    assert_ne!(gaps, Vec::<RawRow>::new());
    assert_eq!(f.sensor_state(C).epoch, epoch);
    assert!(
        !f.store
            .current_sensors_of_customer(CUSTOMER)
            .unwrap()
            .contains(&C.to_string())
    );
    f.move_c(OTHER, MOVE + MINUTE);
    f.assert_anew(epoch + 1, MOVE, BORDER);
    assert_eq!(f.rows(super::super::super::DAI_SENSOR_GAPS), gaps);
    assert_eq!(
        f.rows(super::super::super::DAI_SENSOR_DEPARTURES),
        departures
    );
}

#[test]
fn marking_one_sensor_keeps_its_customers_other_sensor_collecting() {
    let f = setup();
    f.cursors(&[A, C], at(0));
    let marked = f.batch(
        C,
        Kind::DnsName,
        at(0),
        vec![dns("marked", at(1), at(2), 1)],
    );
    let unmarked = f.batch(
        A,
        Kind::DnsName,
        at(0),
        vec![dns("unmarked", at(1), at(2), 1)],
    );
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, C, Some(MOVE))
        })
        .unwrap();
    let snapshot = f.db().snapshot();
    let given = f
        .store
        .node_map()
        .sensor_names_in_snapshot(&snapshot)
        .unwrap();
    let owners = f.dai().sensor_owners_in(&snapshot, given).unwrap();
    for customer in [CUSTOMER, OTHER, 3] {
        assert!(!owners.belongs_to(C, customer));
        assert_eq!(owners.belongs_to(A, customer), customer == CUSTOMER);
    }
    let before = f.rows(super::super::super::DAI_OBSERVATIONS);
    assert!(matches!(
        f.store(&marked, at(6)),
        DaiStoreOutcome::NotCollected { .. }
    ));
    assert_eq!(f.rows(super::super::super::DAI_OBSERVATIONS), before);
    f.stored(&unmarked, at(6));
    assert_eq!(
        f.rows(super::super::super::DAI_OBSERVATIONS).len(),
        before.len() + 1
    );
}

#[test]
fn returning_to_a_marked_name_restarts_dai_at_the_preserved_move_time() {
    for missing_profile in [false, true] {
        for move_time in [None, Some(MOVE)] {
            for same_write in [false, true] {
                let f = setup();
                f.collect_c();
                let epoch = f.sensor_state(C).epoch;
                super::super::super::restore_record::write(
                    f.db(),
                    jiff::Timestamp::from_nanosecond(i128::from(at(32))).unwrap(),
                    jiff::Timestamp::from_nanosecond(i128::from(MOVE)).unwrap(),
                    None,
                )
                .unwrap();
                f.dai()
                    .write(|tx| f.store.sensor_customers_map().mark_sensor(tx, C, move_time))
                    .unwrap();
                let old = node_named(f.db(), "c");
                let mut absent = old.clone();
                if missing_profile {
                    absent.profile = None;
                } else {
                    absent.profile.as_mut().unwrap().hostname.clear();
                }
                node_table(f.db(), at(35))
                    .update(old.id, &old.clone().into(), &absent.clone().into())
                    .unwrap();
                let f = f.reopen();
                let mut returned = old.clone();
                if same_write {
                    returned.profile.as_mut().unwrap().customer_id = OTHER;
                }
                node_table(f.db(), at(40))
                    .update(old.id, &absent.into(), &returned.into())
                    .unwrap();
                let f = f.reopen();
                if !same_write {
                    assert_eq!(f.sensor_state(C).epoch, epoch);
                    f.move_c(OTHER, at(50));
                }
                let f = f.reopen();
                let time = move_time.unwrap_or(if same_write { at(40) } else { at(50) });
                let border = if move_time.is_some() { BORDER } else { time };
                f.assert_anew(epoch + 1, time, border);
                assert_eq!(f.sensor_state(C).moved.unwrap().time, time);
            }
        }
    }
}

#[test]
fn consecutive_marked_renames_restart_dai_at_the_current_names_boundary() {
    for existing_first in [false, true] {
        let f = setup();
        f.cursors(&[GONE], at(-30));
        let gone = node_named(f.db(), "g");
        node_table(f.db(), at(20)).remove(gone.id).unwrap();
        f.dai()
            .write(|tx| {
                f.store
                    .sensor_customers_map()
                    .mark_sensor(tx, C, Some(MOVE))
            })
            .unwrap();
        let (first, last, sensor, start) = if existing_first {
            ("g.example", "fresh.example", "piglet.fresh.example", MOVE)
        } else {
            ("fresh.example", "g.example", GONE, at(40))
        };
        edit_node(f.db(), "c", at(35), |profile| {
            profile.hostname = first.to_string();
        })
        .unwrap();
        edit_node(f.db(), "c", at(40), |profile| {
            profile.hostname = last.to_string();
        })
        .unwrap();
        let before = f.sensor_state(sensor);
        f.move_c(OTHER, at(50));
        let state = f.sensor_state(sensor);
        assert_eq!(state.epoch, before.epoch + 1);
        assert_eq!(
            state.first_cursor_time,
            before.first_cursor_time.map(|_| start)
        );
        assert_eq!(state.moved.unwrap().time, start);
        let border = if existing_first { BORDER } else { at(40) };
        for kind in KINDS {
            if let Some(row) = f.row(sensor, kind) {
                assert_eq!(row, CursorRow::at(border).unwrap());
            }
        }
    }
}

#[test]
fn moving_a_mark_earlier_shortens_the_saved_loss() {
    let f = setup();
    f.collect_c();
    let epoch = f.sensor_state(C).epoch;
    for time in [MOVE, MOVE - 2 * MINUTE] {
        f.dai()
            .write(|tx| {
                f.store
                    .sensor_customers_map()
                    .mark_sensor(tx, C, Some(time))
            })
            .unwrap();
    }
    let time = MOVE - 2 * MINUTE;
    for kind in KINDS {
        assert!(
            f.gaps_of(CUSTOMER, C, kind)
                .iter()
                .all(|(_, end)| *end <= time)
        );
    }
    let saved = f.rows(super::super::super::DAI_SENSOR_DEPARTURES);
    for (key, _) in &saved {
        let (_, sensor, until) = super::super::lost_sensor::decode_departure_key(key).unwrap();
        if sensor == C {
            assert!(until <= time);
        }
    }
    f.move_c(OTHER, MOVE + MINUTE);
    f.assert_anew(epoch + 1, time, NOON + 30 * MINUTE);
    assert_eq!(f.rows(super::super::super::DAI_SENSOR_DEPARTURES), saved);
}

#[test]
fn marking_before_a_known_move_shortens_the_earlier_owners_saved_loss() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    f.move_c(OTHER, MOVE + MINUTE);
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, C, Some(MOVE))
        })
        .unwrap();
    for kind in KINDS {
        assert!(
            f.gaps_of(CUSTOMER, C, kind)
                .iter()
                .all(|(_, end)| *end <= MOVE)
        );
    }
    let departures: Vec<_> = f
        .rows(super::super::super::DAI_SENSOR_DEPARTURES)
        .iter()
        .filter_map(|(key, _)| {
            let (customer, sensor, until) =
                super::super::lost_sensor::decode_departure_key(key).unwrap();
            (sensor == C).then_some((customer, until))
        })
        .collect();
    assert_eq!(departures, [(CUSTOMER, MOVE)]);
    for customer in [CUSTOMER, OTHER] {
        assert!(
            !f.store
                .current_sensors_of_customer(customer)
                .unwrap()
                .contains(&C.to_string())
        );
    }
}

#[test]
fn a_marked_rename_shortens_the_existing_names_saved_losses() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.collect_c();
    f.move_c(OTHER, MOVE + MINUTE);
    node_table(f.db(), MOVE + 2 * MINUTE)
        .remove(node_named(f.db(), "c").id)
        .unwrap();
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, A, Some(MOVE))
        })
        .unwrap();
    edit_node(f.db(), "a", MOVE + 3 * MINUTE, |profile| {
        profile.hostname = "c.example".to_string();
    })
    .unwrap();
    let departures: Vec<_> = f
        .rows(super::super::super::DAI_SENSOR_DEPARTURES)
        .iter()
        .filter_map(|(key, _)| {
            let (customer, sensor, until) =
                super::super::lost_sensor::decode_departure_key(key).unwrap();
            (sensor == C).then_some((customer, until))
        })
        .collect();
    assert_eq!(departures, [(CUSTOMER, MOVE)]);
    for kind in KINDS {
        assert!(
            f.gaps_of(CUSTOMER, C, kind)
                .iter()
                .all(|(_, end)| *end <= MOVE)
        );
    }
    let marked: Vec<_> = f
        .store
        .marked_sensors()
        .unwrap()
        .into_iter()
        .map(|mark| mark.sensor)
        .collect();
    assert_eq!(marked, [C]);
}

#[test]
fn revising_a_former_name_preserves_a_later_nodes_saved_loss() {
    let f = setup();
    f.collect_c();
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, C, Some(MOVE))
        })
        .unwrap();
    edit_node(f.db(), "c", MOVE + 5 * MINUTE, |profile| {
        profile.hostname = "new.example".to_string();
    })
    .unwrap();
    edit_node(f.db(), "a", MOVE + 10 * MINUTE, |profile| {
        profile.hostname = "c.example".to_string();
    })
    .unwrap();
    let mut state = f.sensor_state(C);
    state.last_record_time = Some(MOVE + 12 * MINUTE);
    let dai = f.dai();
    dai.write(|tx| dai.put_sensor_state(tx, C, &state)).unwrap();
    edit_node(f.db(), "a", MOVE + 20 * MINUTE, |profile| {
        profile.customer_id = OTHER;
    })
    .unwrap();
    dai.write(|tx| {
        f.store
            .sensor_customers_map()
            .mark_sensor(tx, "piglet.new.example", Some(MOVE - MINUTE))
    })
    .unwrap();
    let departures: Vec<_> = f
        .rows(super::super::super::DAI_SENSOR_DEPARTURES)
        .iter()
        .filter_map(|(key, _)| {
            let (customer, sensor, until) =
                super::super::lost_sensor::decode_departure_key(key).unwrap();
            (customer == CUSTOMER && sensor == C).then_some(until)
        })
        .collect();
    assert_eq!(departures, [MOVE - MINUTE, MOVE + 20 * MINUTE]);
    let parts: Vec<_> = f
        .store
        .sensor_customers_map()
        .parts(CUSTOMER, C, MOVE..(MOVE + 30 * MINUTE))
        .unwrap()
        .parts
        .into_iter()
        .map(|part| (part.start, part.end))
        .collect();
    assert_eq!(parts, [(MOVE + 10 * MINUTE, MOVE + 20 * MINUTE)]);
    assert!(
        f.store
            .current_sensors_of_customer(OTHER)
            .unwrap()
            .contains(&C.to_string())
    );
}

#[test]
fn an_earlier_correction_remembers_customers_removed_from_the_history() {
    let f = setup();
    f.collect_c();
    let node = node_named(f.db(), "c");
    node_table(f.db(), MOVE - MINUTE).remove(node.id).unwrap();
    crate::Map::open(f.db(), crate::tables::SENSOR_CUSTOMERS)
        .unwrap()
        .delete(C.as_bytes())
        .unwrap();
    node_table(f.db(), MOVE).put(&node).unwrap();
    f.move_c(OTHER, MOVE + 4 * MINUTE);
    for time in [MOVE, MOVE - MINUTE] {
        f.dai()
            .write(|tx| {
                f.store
                    .sensor_customers_map()
                    .mark_sensor(tx, C, Some(time))
            })
            .unwrap();
    }
    let departures: Vec<_> = f
        .rows(super::super::super::DAI_SENSOR_DEPARTURES)
        .iter()
        .filter_map(|(key, _)| {
            let (customer, sensor, until) =
                super::super::lost_sensor::decode_departure_key(key).unwrap();
            (customer == CUSTOMER && sensor == C).then_some(until)
        })
        .collect();
    assert_eq!(departures, [MOVE - MINUTE]);
}
