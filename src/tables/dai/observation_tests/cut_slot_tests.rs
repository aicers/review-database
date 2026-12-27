//! Tests of the slots of which an agent left observations out: how they are stored,
//! the change feed, and their retention, deletion and restore.

use super::super::cut_slot::{CutSlotRow, customer_pair_key, cut_slot_key, decode_cut_slot_key};
use super::super::retention::DaiRetentionRun;
use super::*;
use crate::{DaiFeedChange, DaiFeedChangeKind, DaiFeedOrder, DaiFeedRequest};

/// The numbers of a send: `left_out`, `left_out_one_device` and the minutes after
/// the slot start it counted from.
type Numbers = (u64, u64, i64);

fn numbers(row: &CutSlotRow, slot_start: i64) -> Numbers {
    (
        row.left_out,
        row.left_out_one_device,
        (row.counted_from - slot_start) / MINUTE,
    )
}

impl Fixture {
    /// Returns a one-part send without observations that left out `numbers`.
    fn cut(
        &self,
        (sensor, kind): (&str, Kind),
        slot: i64,
        numbers: Numbers,
    ) -> DaiObservationBatch {
        let (left_out, left_out_one_device, counted_from) = numbers;
        DaiObservationBatch {
            left_out,
            left_out_one_device,
            counted_from: slot + counted_from * MINUTE,
            ..self.batch(sensor, kind, slot, Vec::new())
        }
    }

    /// Stores such a send right after its slot.
    fn send_cut(&self, pair: (&str, Kind), slot: i64, numbers: Numbers) {
        self.stored(&self.cut(pair, slot, numbers), slot + 6 * MINUTE);
    }

    /// Returns the customer, sensor, kind and start of each cut slot stored, with its
    /// numbers.
    fn cut_slots(&self) -> Vec<(u32, String, Kind, i64, Numbers)> {
        self.rows(super::super::super::DAI_CUT_SLOTS)
            .into_iter()
            .map(|(key, value)| {
                let (customer, sensor, kind, slot) = decode_cut_slot_key(&key).unwrap();
                let row = super::super::super::deserialize(&value).unwrap();
                (customer, sensor, kind, slot, numbers(&row, slot))
            })
            .collect()
    }

    /// Returns the start and the numbers of each cut slot stored.
    fn cut_numbers(&self) -> Vec<(i64, Numbers)> {
        let slots = self.cut_slots().into_iter();
        slots.map(|(.., slot, numbers)| (slot, numbers)).collect()
    }

    /// Returns the changes about cut slots of `customer`: the times each was recorded
    /// and observed at, its sensor and kind, and how many were left out.
    fn left_out_changes(&self, customer: u32) -> Vec<(i64, i64, String, Kind, u64)> {
        let request = DaiFeedRequest {
            order: DaiFeedOrder::OldestFirst,
            from: None,
            limit: 500,
            kinds: Some(vec![DaiFeedChangeKind::ObservationsLeftOut]),
            recorded: None,
        };
        let page = self
            .store
            .dai_change_feed(customer, &request, NOON)
            .unwrap();
        page.changes
            .into_iter()
            .map(|entry| {
                let DaiFeedChange::ObservationsLeftOut {
                    sensor,
                    kind,
                    slot_start,
                    left_out,
                } = entry.change
                else {
                    panic!("{:?}", entry.change);
                };
                assert_eq!(slot_start, entry.observed_at);
                (entry.recorded_at, slot_start, sensor, kind, left_out)
            })
            .collect()
    }

    fn notice(&self, customer: u32, sensor: &str, kind: Kind) -> Option<i64> {
        let dai = self.dai();
        let key = customer_pair_key(customer, sensor, kind);
        dai.read(|txn| Dai::get_row(txn, &dai.cut_slot_notices, &key))
            .unwrap()
    }
}

const NAMES: (&str, Kind) = (A, Kind::DnsName);

#[test]
fn a_send_that_left_something_out_is_stored_as_any_other_with_its_numbers() {
    let f = setup();
    f.cursors(&[A], at(0));
    let observation = || vec![dns("x", at(1), at(2), 1)];
    // The numbers are fixed with the first part to come, whichever that is.
    let mut parts = [0, 1].map(|index| DaiObservationBatch {
        send_id: 1,
        part: index,
        part_count: 2,
        ..f.cut(NAMES, at(0), (7, 2, 1))
    });
    parts[0].observations = observation();
    f.store(&parts[1], at(6));
    assert_eq!(f.cut_slots(), []);
    f.stored(&parts[0], at(6));
    assert_eq!(
        f.cut_slots(),
        [(CUSTOMER, A.to_string(), Kind::DnsName, at(0), (7, 2, 1))]
    );
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(5));
    assert_eq!(f.observations().len(), 1);

    // A repeated part changes nothing.
    let before = (f.dump(), f.left_out_changes(CUSTOMER));
    for part in &parts {
        f.stored(part, at(7) + 2 * DAY);
    }
    assert_eq!((f.dump(), f.left_out_changes(CUSTOMER)), before);

    // A send of one part, and one that left out nothing.
    f.send_cut(NAMES, at(5), (0, 3, 0));
    f.send_cut(NAMES, at(10), (0, 0, 0));
    assert_eq!(f.cut_numbers(), [(at(0), (7, 2, 1)), (at(5), (0, 3, 0))]);
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, at(15));
}

/// Marks, gaps and slots confirmed out of order are as without the numbers.
#[test]
fn the_numbers_change_nothing_else() {
    let stored = [(0, 0, 0), (4, 5, 0)].map(|(left_out, left_out_one_device, _)| {
        let f = setup();
        f.cursors(&[A], at(0));
        let mut skipping = f.batch(A, Kind::DnsName, at(20), vec![dns("x", at(21), at(21), 1)]);
        skipping.lost_before = Some(at(10));
        let filling = f.batch(A, Kind::DnsName, at(5), Vec::new());
        for batch in [skipping, filling] {
            let batch = DaiObservationBatch {
                send_id: 1,
                left_out,
                left_out_one_device,
                ..batch
            };
            f.stored(&batch, at(26));
        }
        let gaps = f.gaps(A, Kind::DnsName);
        assert_eq!(gaps, [(at(0), at(5))]);
        let row = f.row(A, Kind::DnsName).unwrap();
        // Not the site, whose token is drawn at random.
        let observations: Vec<_> = f
            .observations()
            .into_iter()
            .map(|(sensor, kind, slot, row)| (sensor, kind, slot, row.body, row.count))
            .collect();
        let last_store_time = f.sensor_state(A).last_store_time;
        (gaps, row, observations, f.pending(), last_store_time)
    });
    assert_eq!(stored[0], stored[1]);
}

#[test]
fn two_sends_of_a_slot_leave_the_numbers_of_the_one_that_tells_what_is_missing() {
    // Each pair of sends, the numbers left when the first comes first, and when the
    // second does.
    let cases: [(Numbers, Numbers, Option<Numbers>, Option<Numbers>); 13] = [
        // Another `counted_from`: the earlier one, whatever its numbers.
        ((9, 9, 0), (1, 1, 1), Some((9, 9, 0)), Some((9, 9, 0))),
        ((1, 9, 0), (9, 1, 1), Some((1, 9, 0)), Some((1, 9, 0))),
        ((0, 1, 0), (5, 0, 1), Some((0, 1, 0)), Some((0, 1, 0))),
        // The same: the smaller `left_out`, whatever the other number.
        ((3, 9, 1), (4, 0, 1), Some((3, 9, 1)), Some((3, 9, 1))),
        ((0, 9, 1), (4, 0, 1), Some((0, 9, 1)), Some((0, 9, 1))),
        // That equal too: the smaller `left_out_one_device`.
        ((3, 1, 1), (3, 2, 1), Some((3, 1, 1)), Some((3, 1, 1))),
        ((3, 0, 1), (3, 2, 1), Some((3, 0, 1)), Some((3, 0, 1))),
        ((3, 1, 1), (3, 1, 1), Some((3, 1, 1)), Some((3, 1, 1))),
        // One that left out nothing and counted from no later deletes the row, but
        // leaves no trace for one to come.
        ((3, 1, 1), (0, 0, 1), None, Some((3, 1, 1))),
        ((3, 1, 1), (0, 0, 0), None, Some((3, 1, 1))),
        ((0, 1, 1), (0, 0, 0), None, Some((0, 1, 1))),
        // One that counted from later does nothing.
        ((3, 1, 1), (0, 0, 2), Some((3, 1, 1)), Some((3, 1, 1))),
        ((0, 0, 1), (0, 0, 0), None, None),
    ];
    let f = setup();
    f.cursors(&[A], at(0));
    let mut slot = at(0);
    for (first, second, forward, backward) in cases {
        for (sends, expected) in [([first, second], forward), ([second, first], backward)] {
            for numbers in sends {
                f.send_cut(NAMES, slot, numbers);
            }
            let row = f
                .cut_numbers()
                .into_iter()
                .find(|(start, _)| *start == slot);
            assert_eq!(row.map(|(_, row)| row), expected, "{sends:?}");
            slot += 5 * MINUTE;
        }
    }
    assert_eq!(f.row(A, Kind::DnsName).unwrap().cursor, slot);
}

#[test]
fn an_old_slot_is_recorded_too_and_a_kind_that_is_off_is_not() {
    let f = setup();
    f.cursors(&[A], at(0));
    let now = at(0) + 8 * DAY;
    let mut batch = f.cut(NAMES, at(0), (2, 0, 0));
    batch.observations = vec![dns("x", at(1), at(1), 1)];
    f.stored(&batch, now);
    assert_eq!((f.observations().len(), f.summaries().len()), (0, 1));
    assert_eq!(f.cut_numbers(), [(at(0), (2, 0, 0))]);

    // The cursor row of a kind turned off stays, so a send of it is still taken.
    let leases = (A, Kind::Dhcpv6Lease);
    f.send_cut(leases, at(0), (2, 0, 0));
    assert_eq!(f.cut_slots().len(), 2);
    let before = (f.cut_slots(), f.left_out_changes(CUSTOMER));
    let revision = f.dai().settings(CUSTOMER).unwrap().revision;
    let update = DaiSettingsUpdate {
        observation_kinds: Vec::new(),
        ..settings_update(true)
    };
    f.dai()
        .set_settings(CUSTOMER, revision, &update, &at(10))
        .unwrap();
    // Neither one that left something out, nor one that would delete the row.
    f.send_cut(leases, at(5), (2, 0, 0));
    f.send_cut(leases, at(0), (0, 0, 0));
    assert_eq!((f.cut_slots(), f.left_out_changes(CUSTOMER)), before);
    assert_eq!(f.row(A, Kind::Dhcpv6Lease).unwrap().cursor, at(10));
}

// ---- The change feed ----

#[test]
fn a_sensor_and_kind_gets_one_change_in_24_hours() {
    let f = setup();
    f.set_enabled(OTHER, true, at(-60));
    f.cursors(&["all"], at(0));
    let first = at(6);
    // Only `left_out` counts.
    f.send_cut(NAMES, at(-5), (0, 9, 0));
    assert_eq!(f.left_out_changes(CUSTOMER), []);
    f.stored(&f.cut(NAMES, at(0), (4, 1, 0)), first);
    let change = |now, slot, (sensor, kind): (&str, Kind), left_out| {
        (now, slot, sensor.to_string(), kind, left_out)
    };
    let mut expected = vec![change(first, at(0), NAMES, 4)];
    assert_eq!(f.left_out_changes(CUSTOMER), expected);

    // The customer is within its learning period.
    let settings = f.store.dai_settings(CUSTOMER).unwrap();
    assert!(super::super::change_feed::is_learning(&settings, first));

    // Later slots, one stored a moment earlier, and other numbers of the same slot.
    for (slot, numbers, now) in [
        (at(5), (1, 0, 0), first),
        (at(10), (1, 0, 0), first - 1),
        (at(0), (3, 1, 0), first + HOUR),
        (at(15), (1, 0, 0), first + DAY - 1),
    ] {
        f.stored(&f.cut(NAMES, slot, numbers), now);
    }
    assert_eq!(f.left_out_changes(CUSTOMER), expected);
    assert_eq!(f.notice(CUSTOMER, A, Kind::DnsName), Some(first));

    // Another kind, another sensor and another customer have their own.
    for (index, pair) in [(1, (A, Kind::Ntlm)), (2, (B, Kind::DnsName))] {
        f.stored(&f.cut(pair, at(0), (index, 0, 0)), first + 1);
        expected.push(change(first + 1, at(0), pair, index));
    }
    assert_eq!(f.left_out_changes(CUSTOMER), expected);
    assert_eq!(f.left_out_changes(OTHER), []);
    let of_other = (D, Kind::DnsName);
    f.stored(&f.cut(of_other, at(0), (8, 0, 0)), first);
    assert_eq!(
        f.left_out_changes(OTHER),
        [change(first, at(0), of_other, 8)]
    );
    assert_eq!(f.left_out_changes(CUSTOMER), expected);

    // After exactly 24 hours there is another, of the slot sent then.
    f.stored(&f.cut(NAMES, at(20), (6, 0, 0)), first + DAY);
    f.stored(&f.cut(NAMES, at(25), (6, 0, 0)), first + DAY);
    expected.push(change(first + DAY, at(20), NAMES, 6));
    assert_eq!(f.left_out_changes(CUSTOMER), expected);
}

#[test]
fn a_change_is_written_when_left_out_goes_from_0_to_above() {
    let f = setup();
    f.cursors(&[A], at(0));
    // The row has only the other number, then one that counted more of the slot comes.
    f.stored(&f.cut(NAMES, at(0), (0, 5, 1)), at(6));
    assert_eq!(f.left_out_changes(CUSTOMER), []);
    f.stored(&f.cut(NAMES, at(0), (2, 0, 0)), at(7));
    let slot = |now, left_out| (now, at(0), A.to_string(), Kind::DnsName, left_out);
    assert_eq!(f.left_out_changes(CUSTOMER), [slot(at(7), 2)]);
    // One that is not kept writes none, however long ago the last change was.
    let later = at(7) + 3 * DAY;
    f.stored(&f.cut(NAMES, at(0), (9, 0, 1)), later);
    f.stored(&f.cut(NAMES, at(0), (1, 0, 0)), later);
    assert_eq!(f.cut_numbers(), [(at(0), (1, 0, 0))]);
    assert_eq!(f.left_out_changes(CUSTOMER), [slot(at(7), 2)]);
    // Gone, and back.
    f.stored(&f.cut(NAMES, at(0), (0, 0, 0)), later);
    f.stored(&f.cut(NAMES, at(0), (3, 0, 0)), later);
    assert_eq!(
        f.left_out_changes(CUSTOMER),
        [slot(at(7), 2), slot(later, 3)]
    );
}

/// Two sends that finish at the same time conflict, so one is stored again, and finds
/// the change of the other.
#[test]
fn sends_finishing_at_once_write_one_change() {
    let f = setup();
    f.cursors(&[A], at(0));
    let [first, second] = [at(0), at(5)].map(|slot| f.cut(NAMES, slot, (1, 0, 0)));
    set_before_commit_hook(Box::new(move |db| {
        Dai::open(db)
            .unwrap()
            .store_observations(&second, at(11))
            .unwrap();
    }));
    f.stored(&first, at(12));
    assert_eq!(f.cut_slots().len(), 2);
    let changes = f.left_out_changes(CUSTOMER);
    assert_eq!(changes.len(), 1);
    assert_eq!((changes[0].0, changes[0].1), (at(11), at(5)));
}

// ---- Retention, deletion, moves and restores ----

#[test]
fn retention_deletes_the_slots_that_ended_before_the_history_of_their_customer() {
    let f = setup();
    let row = CutSlotRow {
        left_out: 1,
        left_out_one_device: 0,
        counted_from: 0,
    };
    // 90 days for one customer, 180 for the other, whoever has the sensor.
    let revision = f.dai().settings(CUSTOMER).unwrap().revision;
    let update = DaiSettingsUpdate {
        history_retention_days: Some(90),
        ..settings_update(true)
    };
    f.dai()
        .set_settings(CUSTOMER, revision, &update, &at(0))
        .unwrap();
    let ends = |days: i64| NOON - days * DAY;
    let db = f.store.states.db();
    let slots = db.cf_handle(super::super::super::DAI_CUT_SLOTS).unwrap();
    let notices = db
        .cf_handle(super::super::super::DAI_CUT_SLOT_NOTICES)
        .unwrap();
    for customer in [CUSTOMER, OTHER] {
        for sensor in [A, D] {
            for kind in [Kind::DhcpLease, Kind::DnsName] {
                for end in [90, 180].map(ends) {
                    for slot in [end - 10 * MINUTE, end - 5 * MINUTE, end] {
                        let key = cut_slot_key(customer, sensor, kind, slot);
                        let value = super::super::super::serialize(&row).unwrap();
                        db.put_cf(slots, key, value).unwrap();
                    }
                }
            }
        }
    }
    for (kind, time) in [
        (Kind::DhcpLease, NOON - DAY - 1),
        (Kind::DnsName, NOON - DAY),
        (Kind::Ntlm, NOON),
    ] {
        let key = customer_pair_key(CUSTOMER, A, kind);
        let value = super::super::super::serialize(&time).unwrap();
        db.put_cf(notices, key, value).unwrap();
    }
    let before = f.cut_slots();
    assert_eq!(before.len(), 48);

    let mut run = DaiRetentionRun::new(NOON);
    while !f.store.apply_dai_retention_step(&mut run).unwrap() {}

    let mut kept = before;
    kept.retain(|(customer, .., slot, _)| {
        let start = ends(if *customer == CUSTOMER { 90 } else { 180 });
        slot + 5 * MINUTE >= start
    });
    assert_eq!(kept.len(), 4 * 2 + 4 * 5);
    assert_eq!(f.cut_slots(), kept);
    let left = |kind| f.notice(CUSTOMER, A, kind);
    assert_eq!(
        [Kind::DhcpLease, Kind::DnsName, Kind::Ntlm].map(left),
        [None, Some(NOON - DAY), Some(NOON)]
    );
}

/// The rows of a sensor that moved stay those of the customer they were stored for,
/// also in what a deletion of either deletes.
#[test]
fn a_moved_sensor_leaves_each_customer_its_own_slots() {
    for deleted in [CUSTOMER, OTHER] {
        let f = setup();
        f.set_enabled(OTHER, true, at(-60));
        f.cursors(&[A, C], at(0));
        let pair = (C, Kind::DhcpLease);
        f.send_cut(pair, at(0), (1, 0, 0));
        f.send_cut(NAMES, at(0), (1, 0, 0));
        let mut node = f
            .store
            .node_map()
            .iter(rocksdb::Direction::Forward, None)
            .map(Result::unwrap)
            .find(|node| node.name == "c")
            .unwrap();
        let old = crate::NodeUpdate::from(node.clone());
        node.profile.as_mut().unwrap().customer_id = OTHER;
        let mut nodes = f.store.node_map();
        nodes.set_clock(at(8));
        nodes
            .update(node.id, &old, &crate::NodeUpdate::from(node.clone()))
            .unwrap();
        // A slot from before the border is refused, and leaves nothing.
        let late = f.cut(pair, at(5), (1, 0, 0));
        assert!(matches!(
            f.store(&late, at(16)),
            DaiStoreOutcome::Resync { .. }
        ));
        f.send_cut(pair, at(10), (2, 0, 0));

        let slots = |customer| {
            let status = f.store.dai_collection_status(customer, at(20)).unwrap();
            let slots = status.cut_slots.into_iter();
            slots
                .map(|slots| (slots.sensor, slots.start, slots.left_out))
                .collect::<Vec<_>>()
        };
        let own = [(A.to_string(), at(0), 1), (C.to_string(), at(0), 1)];
        let of_other = [(C.to_string(), at(10), 2)];
        assert_eq!(slots(CUSTOMER), own);
        assert_eq!(slots(OTHER), of_other);
        assert_eq!(f.left_out_changes(CUSTOMER).len(), 2);
        // The change of one customer holds back none of the other.
        assert_eq!(f.left_out_changes(OTHER).len(), 1);

        let rows_left = |f: &Fixture| {
            [
                super::super::super::DAI_CUT_SLOTS,
                super::super::super::DAI_CUT_SLOT_NOTICES,
            ]
            .map(|family| {
                let mut rows = f.rows(family);
                rows.retain(|(key, _)| !key.starts_with(&customer_key(deleted)));
                rows
            })
        };
        let kept = rows_left(&f);
        f.store.delete_dai_customer(deleted, &[]).unwrap();
        assert_eq!(rows_left(&f), kept);
        assert_eq!(f.cut_slots().len(), kept[0].len());
        let notices = f.rows(super::super::super::DAI_CUT_SLOT_NOTICES);
        assert_eq!(notices.len(), kept[1].len());
        assert_eq!(slots(deleted), []);
    }
}

#[test]
fn a_backup_brings_the_slots_back_and_the_slot_sent_again_completes_them() {
    let mut f = setup();
    f.cursors(&[A], at(0));
    f.send_cut(NAMES, at(0), (3, 1, 0));
    f.send_cut(NAMES, at(5), (0, 1, 0));
    let stored = |f: &Fixture| {
        (
            f.cut_slots(),
            f.rows(super::super::super::DAI_CUT_SLOT_NOTICES),
        )
    };
    let before = stored(&f);
    assert_eq!((before.0.len(), before.1.len()), (2, 1));
    f.store.backup(true, 1).unwrap();
    f.send_cut(NAMES, at(0), (0, 0, 0));
    f.send_cut((A, Kind::Ntlm), at(10), (1, 0, 0));
    assert_ne!(stored(&f), before);
    f.store.restore_from_latest_backup().unwrap();
    assert_eq!(stored(&f), before);
    f.send_cut(NAMES, at(0), (0, 0, 0));
    assert_eq!(f.cut_numbers(), [(at(5), (0, 1, 0))]);
}
