use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicI64, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use jiff::{SignedDuration, Timestamp};
use review_protocol::types::WindowOutlierDetail;
use review_protocol::types::{Detail, DetectionEvent, DetectionModel, RawEventKind};

use super::{ArrivalHookPoint, ArrivalKey, ArrivalKeyLengthError, ArrivalPage, next_arrival};
use crate::{
    Store,
    event::{
        EVENT_DELETION_BATCH_SIZE, EventDb, EventFilter, NO_FREE_KEY, PutOutcome,
        REMOVAL_WRITES_LEFT, StoredDetectionEvent, TOO_MANY_EVENTS, TimeSeriesPolicySensors,
        fixture::{
            SENSOR, STAMP_CUSTOMER, conn_body, host, ip, raw_event_event, setup_store, stamp,
            stamp_of_customer, subject_event, time,
        },
    },
    tables::{DETECTION_EVENT_ARRIVAL, LAST_DETECTION_EVENT_ARRIVAL, META},
    test::{DbGuard, acquire_db_permit, capture_warnings},
};

/// 2027-01-15T08:00:00Z, in epoch nanoseconds: the time the tests' clock
/// starts at.
const T0: i64 = 1_800_000_000_000_000_000;
const SECOND: i64 = 1_000_000_000;
/// A scan cap no test reaches.
const NO_CAP: usize = 1_000;

/// Makes the writes of `store` read the time from the returned value, which
/// the test moves by hand, starting at `start`.
fn manual_clock(store: &Store, start: i64) -> Arc<AtomicI64> {
    let now = Arc::new(AtomicI64::new(start));
    let clock = Arc::clone(&now);
    store
        .states
        .arrival()
        .set_clock(Arc::new(move || -> anyhow::Result<i64> {
            Ok(clock.load(Ordering::SeqCst))
        }));
    now
}

/// Returns the rows of the arrival index, in key order.
fn index_rows(db: &EventDb) -> Vec<ArrivalKey> {
    let cf = db.inner.cf_handle(DETECTION_EVENT_ARRIVAL).unwrap();
    db.inner
        .iterator_cf(cf, rocksdb::IteratorMode::Start)
        .map(|row| ArrivalKey::try_from(&*row.unwrap().0).unwrap())
        .collect()
}

fn index_event_keys(db: &EventDb) -> Vec<i128> {
    index_rows(db).iter().map(ArrivalKey::event_key).collect()
}

fn record_keys(db: &EventDb) -> Vec<i128> {
    db.iter_forward().map(|item| item.unwrap().0).collect()
}

/// A filter with no condition.
fn all() -> EventFilter {
    EventFilter::new(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
        None, None, None, None,
    )
}

/// A filter selecting the events of `sensors`, header-less time-series events
/// through `policies`.
fn of_sensors(sensors: &[&str], policies: TimeSeriesPolicySensors) -> EventFilter {
    EventFilter::new(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some((sensors.iter().map(ToString::to_string).collect(), policies)),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
}

/// A filter selecting the events stored for `customers`.
fn of_customers(customers: &[u32]) -> EventFilter {
    EventFilter {
        customers: Some(customers.to_vec()),
        ..all()
    }
}

fn event_keys(page: &ArrivalPage) -> Vec<i128> {
    page.events.iter().map(|(key, _)| *key).collect()
}

/// A `Conn` event of `sensor` at `time`, one second apart for each
/// `offset`.
fn sensor_event(sensor: &str, offset: i64) -> DetectionEvent {
    raw_event_event(
        after(time(), offset),
        sensor,
        conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
    )
}

fn after(time: Timestamp, seconds: i64) -> Timestamp {
    time.checked_add(SignedDuration::from_secs(seconds))
        .unwrap()
}

/// A `WindowOutlier` event of the time series `time_series_id` with no
/// header sensor.
fn sensorless_series_event(time_series_id: &str) -> DetectionEvent {
    let mut event = subject_event(host("192.0.2.1"), Vec::new());
    event.sensor = None;
    event.detection_model = DetectionModel::WindowOutlier;
    event.raw_event_kind = RawEventKind::Tls;
    event.detail = Detail::WindowOutlier(WindowOutlierDetail {
        time_series_id: time_series_id.to_string(),
        window_start: time(),
        nearest_cluster_id: 1,
        distance: 2.0,
        top_slots: Vec::new(),
        truncated: 0,
        pcap_truncated: None,
    });
    event
}

#[test]
fn an_arrival_key_round_trips_its_24_bytes() {
    let key = ArrivalKey::new(T0, -(7_i128 << 64) | 3);
    let bytes = key.to_bytes();
    assert_eq!(&bytes[..8], &T0.to_be_bytes());
    assert_eq!(&bytes[8..], &(-(7_i128 << 64) | 3).to_be_bytes());
    assert_eq!(ArrivalKey::from(bytes), key);
    assert_eq!(ArrivalKey::try_from(&bytes[..]), Ok(key));
    assert_eq!(<[u8; 24]>::from(key), bytes);
    assert_eq!(
        ArrivalKey::try_from(&bytes[..23]),
        Err(ArrivalKeyLengthError(23))
    );
}

#[test]
fn arrival_times_increase_and_stay_non_negative() {
    assert_eq!(next_arrival(T0, None).unwrap(), T0);
    assert_eq!(next_arrival(-5, None).unwrap(), 0);
    assert_eq!(next_arrival(T0, Some(T0 - 1)).unwrap(), T0);
    assert_eq!(next_arrival(T0, Some(T0)).unwrap(), T0 + 1);
    assert_eq!(next_arrival(T0 - SECOND, Some(T0)).unwrap(), T0 + 1);
    assert!(next_arrival(T0, Some(i64::MAX)).is_err());
}

#[test]
fn put_writes_one_index_row_per_record() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = sensor_event(SENSOR, 0);
    let first = db.put(&event, &stamp()).unwrap();
    let second = store.events().put(&event, &stamp()).unwrap();
    assert_ne!(first, second);

    let rows = index_rows(&db);
    assert_eq!(index_event_keys(&db), [first, second]);
    assert!(rows[0].arrival() < rows[1].arrival());
}

#[test]
fn put_unless_stored_writes_a_row_only_when_it_stores() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let event = sensor_event(SENSOR, 0);
    let PutOutcome::Stored(first) = db.put_unless_stored(&event, &stamp()).unwrap() else {
        panic!("the event is not stored yet");
    };
    assert_eq!(
        db.put_unless_stored(&event, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(index_event_keys(&db), [first]);

    // The same event bytes from another clustering model are another event.
    let mut other_model = stamp();
    other_model.clustering_model_id = Some(3);
    let PutOutcome::Stored(second) = db.put_unless_stored(&event, &other_model).unwrap() else {
        panic!("another clustering model's event is not stored yet");
    };
    assert_ne!(first, second);
    assert_eq!(record_keys(&db).len(), 2);
    assert_eq!(index_event_keys(&db), [first, second]);

    // A rejected event, and an event `put` cannot store, write no row.
    NO_FREE_KEY.set(true);
    let rejected = db.put_unless_stored(&sensor_event(SENSOR, 1), &stamp());
    let failed = db.put(&sensor_event(SENSOR, 2), &stamp());
    NO_FREE_KEY.set(false);
    assert!(matches!(rejected.unwrap(), PutOutcome::Rejected(_)));
    assert!(failed.is_err());
    assert_eq!(record_keys(&db).len(), 2);
    assert_eq!(index_event_keys(&db), [first, second]);
}

/// A last arrival time of an invalid length, which cannot be decoded.
const INVALID_LAST_ARRIVAL: &[u8] = &[1, 2, 3];

/// The records with their stored values, the arrival-index rows and the
/// stored last arrival time.
type Contents = (Vec<(i128, Vec<u8>)>, Vec<ArrivalKey>, Option<Vec<u8>>);

/// A store reopened, so that its arrival cache is empty, over a `meta` whose
/// last arrival time has an invalid length, holding one stored event.
///
/// The fields drop in order: the store before its directories, and those
/// before the permit.
struct UnreadableLastArrival {
    store: Store,
    /// The event stored before the last arrival time was overwritten.
    stored: DetectionEvent,
    _data_dir: tempfile::TempDir,
    _backup_dir: tempfile::TempDir,
    _permit: DbGuard<'static>,
}

impl UnreadableLastArrival {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let data_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let open = || Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
        let stored = sensor_event(SENSOR, 0);
        {
            let store = open();
            let db = store.events();
            assert!(matches!(
                db.put_unless_stored(&stored, &stamp()).unwrap(),
                PutOutcome::Stored(_)
            ));
            let meta = db.inner.cf_handle(META).unwrap();
            db.inner
                .put_cf(meta, LAST_DETECTION_EVENT_ARRIVAL, INVALID_LAST_ARRIVAL)
                .unwrap();
        }
        let store = open();
        Self {
            store,
            stored,
            _data_dir: data_dir,
            _backup_dir: backup_dir,
            _permit: permit,
        }
    }

    /// Returns what the store holds of the events.
    fn contents(&self) -> Contents {
        let db = self.store.events();
        let records = record_keys(&db)
            .into_iter()
            .map(|key| (key, db.inner.get(key.to_be_bytes()).unwrap().unwrap()))
            .collect();
        let meta = db.inner.cf_handle(META).unwrap();
        let last = db.inner.get_cf(meta, LAST_DETECTION_EVENT_ARRIVAL).unwrap();
        (records, index_rows(&db), last)
    }
}

/// An event already stored is told apart without reading the last arrival
/// time, which a reopened store whose `meta` holds an unreadable one could
/// not read.
#[test]
fn put_unless_stored_finds_a_stored_event_when_the_last_arrival_time_is_unreadable() {
    let fixture = UnreadableLastArrival::new();
    let before = fixture.contents();
    assert_eq!(before.0.len(), 1);
    assert_eq!(before.1.len(), 1);
    assert_eq!(before.2.as_deref(), Some(INVALID_LAST_ARRIVAL));

    let db = fixture.store.events();
    assert_eq!(
        db.put_unless_stored(&fixture.stored, &stamp()).unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(fixture.contents(), before);
}

/// An event with no free key is rejected without reading the last arrival
/// time, which a reopened store whose `meta` holds an unreadable one could
/// not read.
#[test]
fn put_unless_stored_rejects_an_event_with_no_free_key_when_the_last_arrival_time_is_unreadable() {
    let fixture = UnreadableLastArrival::new();
    let before = fixture.contents();

    let db = fixture.store.events();
    NO_FREE_KEY.set(true);
    let outcome = db.put_unless_stored(&sensor_event(SENSOR, 1), &stamp());
    NO_FREE_KEY.set(false);
    assert_eq!(
        outcome.unwrap(),
        PutOutcome::Rejected(TOO_MANY_EVENTS.to_string())
    );
    assert_eq!(fixture.contents(), before);
}

/// An event that needs a record still fails when the last arrival time is
/// unreadable, and writes nothing.
#[test]
fn a_new_record_fails_without_a_partial_write_when_the_last_arrival_time_is_unreadable() {
    let fixture = UnreadableLastArrival::new();
    let before = fixture.contents();

    let db = fixture.store.events();
    let unless_stored = db
        .put_unless_stored(&sensor_event(SENSOR, 1), &stamp())
        .unwrap_err();
    assert!(format!("{unless_stored:#}").contains("must be 8 bytes, got 3"));
    let put = db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap_err();
    assert!(format!("{put:#}").contains("must be 8 bytes, got 3"));
    assert_eq!(fixture.contents(), before);
}

/// An event stored late, with a time two days before the others, is read
/// after the events that arrived before it, and a read from the cursor
/// returned reads only what arrived after it.
#[test]
fn the_read_follows_arrival_order_and_goes_on_from_its_cursor() {
    let (_permit, store) = setup_store();
    let now = manual_clock(&store, T0);
    let db = store.events();
    let early = db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    now.fetch_add(SECOND, Ordering::SeqCst);
    let next = db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    now.fetch_add(SECOND, Ordering::SeqCst);
    let late = db
        .put(&sensor_event(SENSOR, -2 * 24 * 3600), &stamp())
        .unwrap();
    // In key order the late event comes first.
    assert_eq!(record_keys(&db), [late, early, next]);

    let page = db.read_by_arrival(&all(), None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [early, next, late]);
    assert_eq!(
        page.last_scanned,
        Some(ArrivalKey::new(T0 + 2 * SECOND, late))
    );
    assert!(!page.has_more);

    now.fetch_add(SECOND, Ordering::SeqCst);
    let newer = db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap();
    let page = db
        .read_by_arrival(&all(), page.last_scanned, 10, NO_CAP)
        .unwrap();
    assert_eq!(event_keys(&page), [newer]);
    assert!(!page.has_more);
    let records: Vec<(i128, StoredDetectionEvent)> =
        db.iter_forward().map(Result::unwrap).collect();
    assert_eq!(
        page.events,
        records
            .into_iter()
            .filter(|(key, _)| *key == newer)
            .collect::<Vec<_>>()
    );

    let page = db
        .read_by_arrival(&all(), page.last_scanned, 10, NO_CAP)
        .unwrap();
    assert_eq!(page.events, Vec::new());
    assert_eq!(page.last_scanned, None);
    assert!(!page.has_more);
}

#[test]
fn the_read_returns_at_most_first_events() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let keys: Vec<i128> = (0..3)
        .map(|offset| db.put(&sensor_event(SENSOR, offset), &stamp()).unwrap())
        .collect();
    let rows = index_rows(&db);

    let page = db.read_by_arrival(&all(), None, 2, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), keys[..2]);
    assert_eq!(page.last_scanned, Some(rows[1]));
    assert!(page.has_more);

    let page = db
        .read_by_arrival(&all(), page.last_scanned, 2, NO_CAP)
        .unwrap();
    assert_eq!(event_keys(&page), keys[2..]);
    assert!(!page.has_more);

    let page = db.read_by_arrival(&all(), None, 0, NO_CAP).unwrap();
    assert_eq!(page.events, Vec::new());
    assert_eq!(page.last_scanned, None);
    assert!(page.has_more);
}

/// On a stretch of another customer's events the read scans no more rows
/// than its cap, returns nothing, and moves its cursor along.
#[test]
fn the_read_scans_at_most_the_cap() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mine_first = db.put(&sensor_event("mine", 0), &stamp()).unwrap();
    for offset in 1..=5 {
        db.put(&sensor_event("theirs", offset), &stamp()).unwrap();
    }
    let mine_last = db.put(&sensor_event("mine", 6), &stamp()).unwrap();
    let rows = index_rows(&db);
    let mine = || of_sensors(&["mine"], TimeSeriesPolicySensors::new(HashMap::new()));

    let page = db.read_by_arrival(&mine(), None, 10, 3).unwrap();
    assert_eq!(event_keys(&page), [mine_first]);
    assert_eq!(page.last_scanned, Some(rows[2]));
    assert!(page.has_more);

    let page = db
        .read_by_arrival(&mine(), page.last_scanned, 10, 3)
        .unwrap();
    assert_eq!(page.events, Vec::new());
    assert_eq!(page.last_scanned, Some(rows[5]));
    assert!(page.has_more);

    let page = db
        .read_by_arrival(&mine(), page.last_scanned, 10, 3)
        .unwrap();
    assert_eq!(event_keys(&page), [mine_last]);
    assert_eq!(page.last_scanned, Some(rows[6]));
    assert!(!page.has_more);

    // A cap reached exactly at the end of the index leaves nothing more.
    let page = db.read_by_arrival(&mine(), Some(rows[3]), 10, 3).unwrap();
    assert_eq!(event_keys(&page), [mine_last]);
    assert!(!page.has_more);
}

/// The read selects by sensor, and a header-less time-series event by the
/// sensors of its policy, exactly as the reads in key order do.
#[test]
fn the_read_applies_the_filter_as_the_key_order_reads_do() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let own = db.put(&sensor_event("s1", 0), &stamp()).unwrap();
    let other = db.put(&sensor_event("o1", 1), &stamp()).unwrap();
    let own_series = db
        .put(&sensorless_series_event("7/192.0.2.1"), &stamp())
        .unwrap();
    let other_series = db
        .put(&sensorless_series_event("8/192.0.2.1"), &stamp())
        .unwrap();
    assert_eq!(
        index_event_keys(&db),
        [own, other, own_series, other_series]
    );

    let policies = || {
        TimeSeriesPolicySensors::new(HashMap::from([
            (7, vec!["s1".to_string()]),
            (8, vec!["o1".to_string()]),
        ]))
    };
    let key_order = |filter: &EventFilter| -> Vec<i128> {
        let mut keys: Vec<i128> = db
            .iter_forward()
            .map(Result::unwrap)
            .filter(|(_, record)| record.matches(filter).unwrap().0)
            .map(|(key, _)| key)
            .collect();
        keys.sort_unstable_by_key(|key| index_event_keys(&db).iter().position(|k| k == key));
        keys
    };

    let filter = of_sensors(&["s1"], policies());
    let page = db.read_by_arrival(&filter, None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [own, own_series]);
    assert_eq!(event_keys(&page), key_order(&filter));

    let filter = of_sensors(&["o1"], policies());
    let page = db.read_by_arrival(&filter, None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [other, other_series]);
    assert_eq!(event_keys(&page), key_order(&filter));

    // A policy with none of the customer's sensors selects none of its
    // header-less events.
    let filter = of_sensors(
        &["s1"],
        TimeSeriesPolicySensors::new(HashMap::from([(7, Vec::new())])),
    );
    let page = db.read_by_arrival(&filter, None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [own]);
    assert_eq!(event_keys(&page), key_order(&filter));
}

/// The events of two customers, from one sensor and from none, are read for
/// each customer page by page. An event of the other customer counts as
/// scanned, and the cursor goes past it.
#[test]
fn the_read_pages_through_the_events_of_a_customer() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let shared = sensor_event("shared", 0);
    let series = sensorless_series_event("7/192.0.2.1");
    let keys: Vec<i128> = [
        (&shared, 7),
        (&shared, 8),
        (&series, 8),
        (&series, 7),
        (&shared, 8),
        (&shared, 7),
        (&series, 8),
    ]
    .into_iter()
    .map(|(event, customer)| db.put(event, &stamp_of_customer(customer)).unwrap())
    .collect();
    let rows = index_rows(&db);
    let picked = |positions: &[usize]| positions.iter().map(|&i| keys[i]).collect::<Vec<_>>();

    // Each page: the positions of its events, that of the last row scanned,
    // and whether more follow.
    let check = |filter: &EventFilter, first, max_scan, pages: &[(&[usize], usize, bool)]| {
        let mut cursor = None;
        for (events, last_scanned, has_more) in pages {
            let page = db.read_by_arrival(filter, cursor, first, max_scan).unwrap();
            assert_eq!(event_keys(&page), picked(events));
            assert_eq!(page.last_scanned, Some(rows[*last_scanned]));
            assert_eq!(page.has_more, *has_more);
            cursor = page.last_scanned;
        }
    };
    let seven = of_customers(&[7]);
    // The pages end at the scan limit,
    check(
        &seven,
        10,
        3,
        &[(&[0], 2, true), (&[3, 5], 5, true), (&[], 6, false)],
    );
    // or once they have enough events.
    check(
        &seven,
        1,
        NO_CAP,
        &[(&[0], 0, true), (&[3], 3, true), (&[5], 5, true)],
    );
    check(
        &of_customers(&[8]),
        2,
        NO_CAP,
        &[(&[1, 2], 2, true), (&[4, 6], 6, false)],
    );
    check(
        &of_customers(&[7, 8]),
        10,
        NO_CAP,
        &[(&[0, 1, 2, 3, 4, 5, 6], 6, false)],
    );
    // An empty list and a customer with no event select none, and the read
    // goes through the index all the same.
    for filter in [of_customers(&[]), of_customers(&[9])] {
        check(&filter, 10, 4, &[(&[], 3, true), (&[], 6, false)]);
    }

    // Together with `sensors`, an event has to meet both.
    let both = |sensor: &str| EventFilter {
        customers: Some(vec![7]),
        ..of_sensors(
            &[sensor],
            TimeSeriesPolicySensors::new(HashMap::from([(7, vec!["s1".to_string()])])),
        )
    };
    check(&both("shared"), 10, NO_CAP, &[(&[0, 5], 6, false)]);
    check(&both("s1"), 10, NO_CAP, &[(&[3], 6, false)]);
}

#[test]
fn a_row_whose_record_is_gone_is_skipped_and_counted() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let gone = db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    let kept = db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    let rows = index_rows(&db);
    db.inner.delete(gone.to_be_bytes()).unwrap();

    let page = db.read_by_arrival(&all(), None, 10, 1).unwrap();
    assert_eq!(page.events, Vec::new());
    assert_eq!(page.last_scanned, Some(rows[0]));
    assert!(page.has_more);

    let page = db
        .read_by_arrival(&all(), page.last_scanned, 10, 1)
        .unwrap();
    assert_eq!(event_keys(&page), [kept]);
    assert!(!page.has_more);
}

/// A row whose record cannot be decoded, or has an unknown detection model,
/// is skipped with a warning and counted as scanned.
#[test]
fn a_row_whose_record_is_unreadable_is_skipped_with_a_warning() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let first = db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    let broken = db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    let last = db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap();
    db.put_raw(&broken.to_be_bytes(), b"dummy");
    let rows = index_rows(&db);

    let (page, warnings) = capture_warnings(|| db.read_by_arrival(&all(), None, 10, 2).unwrap());
    assert_eq!(event_keys(&page), [first]);
    assert_eq!(page.last_scanned, Some(rows[1]));
    assert!(page.has_more);
    assert_eq!(warnings.len(), 1, "{warnings:?}");

    // Model 47 is the first number review-protocol has not assigned.
    let unknown = (i128::from(T0) << 64) | (47 << 32);
    let value = db.inner.get(last.to_be_bytes()).unwrap().unwrap();
    db.put_raw(&unknown.to_be_bytes(), &value);
    let cf = db.inner.cf_handle(DETECTION_EVENT_ARRIVAL).unwrap();
    let unknown_row = ArrivalKey::new(rows[2].arrival() + 1, unknown);
    db.inner.put_cf(cf, unknown_row.to_bytes(), []).unwrap();

    let (page, warnings) = capture_warnings(|| {
        db.read_by_arrival(&all(), page.last_scanned, 10, NO_CAP)
            .unwrap()
    });
    assert_eq!(event_keys(&page), [last]);
    assert_eq!(page.last_scanned, Some(unknown_row));
    assert!(!page.has_more);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}

/// While write A is stalled for 61 seconds after stamping its arrival time, a
/// write B started meanwhile waits for it and commits after it, and a reader
/// polling throughout reads A before B and both.
#[test]
fn a_stalled_write_keeps_a_later_one_behind_it() {
    const STALL: i64 = 61 * SECOND;

    let (_permit, store) = setup_store();
    let now = manual_clock(&store, T0);
    let event_a = sensor_event(SENSOR, 0);
    let event_b = sensor_event(SENSOR, 1);

    let (stamped_tx, stamped_rx) = mpsc::channel::<i64>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let (waiting_tx, waiting_rx) = mpsc::channel::<()>();
    let (b_stamped_tx, b_stamped_rx) = mpsc::channel::<(i64, usize)>();
    let locks = AtomicUsize::new(0);
    let stamps = AtomicUsize::new(0);
    let weak: Weak<Store> = Arc::downgrade(&store);
    store
        .states
        .arrival()
        .set_hook(Some(Arc::new(move |point| match point {
            ArrivalHookPoint::BeforeLock => {
                if locks.fetch_add(1, Ordering::SeqCst) == 1 {
                    waiting_tx.send(()).unwrap();
                }
            }
            ArrivalHookPoint::Stamped(arrival) => {
                if stamps.fetch_add(1, Ordering::SeqCst) == 0 {
                    stamped_tx.send(arrival).unwrap();
                    release_rx.lock().unwrap().recv().unwrap();
                } else {
                    // The records committed by the time B stamps.
                    let store = weak.upgrade().unwrap();
                    let committed = store.events().iter_forward().count();
                    b_stamped_tx.send((arrival, committed)).unwrap();
                }
            }
            ArrivalHookPoint::Removed => {}
        })));

    let (key_a, key_b, seen) = std::thread::scope(|scope| {
        let store: &Store = &store;
        let a = scope.spawn(|| store.events().put(&event_a, &stamp()).unwrap());
        assert_eq!(stamped_rx.recv().unwrap(), T0);

        now.fetch_add(STALL, Ordering::SeqCst);
        let b = scope.spawn(|| store.events().put(&event_b, &stamp()).unwrap());
        waiting_rx.recv().unwrap();

        let (polled_tx, polled_rx) = mpsc::channel::<()>();
        let reader = scope.spawn(move || {
            let mut seen = Vec::new();
            let mut cursor = None;
            let mut polls = 0_usize;
            while seen.len() < 2 {
                let page = store
                    .events()
                    .read_by_arrival(&all(), cursor, 10, NO_CAP)
                    .unwrap();
                seen.extend(event_keys(&page));
                cursor = page.last_scanned.or(cursor);
                polls += 1;
                if polls == 1 {
                    polled_tx.send(()).unwrap();
                }
                std::thread::yield_now();
            }
            seen
        });
        polled_rx.recv().unwrap();
        // Neither write has committed while A is stalled.
        assert_eq!(store.events().iter_forward().count(), 0);
        release_tx.send(()).unwrap();

        let key_a = a.join().unwrap();
        let key_b = b.join().unwrap();
        (key_a, key_b, reader.join().unwrap())
    });

    let (b_arrival, committed_before_b) = b_stamped_rx.recv().unwrap();
    assert_eq!(b_arrival, T0 + STALL);
    assert_eq!(committed_before_b, 1, "A committed before B stamped");
    assert_eq!(seen, [key_a, key_b]);
    let db = store.events();
    assert_eq!(
        index_rows(&db),
        [
            ArrivalKey::new(T0, key_a),
            ArrivalKey::new(T0 + STALL, key_b)
        ]
    );
    let mut written = record_keys(&db);
    written.sort_unstable();
    let mut read = seen.clone();
    read.sort_unstable();
    assert_eq!(read, written);
    store.states.arrival().set_hook(None);
}

#[test]
fn arrival_times_increase_when_the_clock_goes_backwards() {
    let (_permit, store) = setup_store();
    let now = manual_clock(&store, T0);
    let db = store.events();
    let first = db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    now.store(T0 - 3600 * SECOND, Ordering::SeqCst);
    let second = db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    now.store(T0 - 7200 * SECOND, Ordering::SeqCst);
    let PutOutcome::Stored(third) = db
        .put_unless_stored(&sensor_event(SENSOR, 2), &stamp())
        .unwrap()
    else {
        panic!("the event is not stored yet");
    };
    assert_eq!(
        index_rows(&db),
        [
            ArrivalKey::new(T0, first),
            ArrivalKey::new(T0 + 1, second),
            ArrivalKey::new(T0 + 2, third),
        ]
    );
    let page = db.read_by_arrival(&all(), None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [first, second, third]);
}

/// Arrival times go on from the last one stamped after the store is
/// reopened, also when the largest index row was deleted before.
#[test]
fn arrival_times_continue_after_reopening() {
    let _permit = acquire_db_permit();
    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let open = || Store::new(data_dir.path(), backup_dir.path(), None).unwrap();

    let last = {
        let store = open();
        let now = manual_clock(&store, T0);
        let db = store.events();
        db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
        now.fetch_add(SECOND, Ordering::SeqCst);
        db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
        index_rows(&db).last().unwrap().arrival()
    };
    assert_eq!(last, T0 + SECOND);

    let deleted = {
        let store = open();
        manual_clock(&store, T0 - 24 * 3600 * SECOND);
        let db = store.events();
        let key = db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap();
        let row = *index_rows(&db).last().unwrap();
        assert_eq!(row, ArrivalKey::new(last + 1, key));
        let cf = db.inner.cf_handle(DETECTION_EVENT_ARRIVAL).unwrap();
        db.inner.delete_cf(cf, row.to_bytes()).unwrap();
        row.arrival()
    };

    let store = open();
    manual_clock(&store, T0 - 24 * 3600 * SECOND);
    let db = store.events();
    let key = db.put(&sensor_event(SENSOR, 3), &stamp()).unwrap();
    let row = *index_rows(&db).last().unwrap();
    assert_eq!(row, ArrivalKey::new(deleted + 1, key));
}

/// After an online restore the last arrival time is the one the restored
/// `meta` holds, not the one stamped since the backup.
#[test]
fn an_online_restore_reloads_the_last_arrival_time() {
    let _permit = acquire_db_permit();
    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let mut store = Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
    let now = manual_clock(&store, T0);
    let backed_up = store
        .events()
        .put(&sensor_event(SENSOR, 0), &stamp())
        .unwrap();
    store.backup(true, 1).unwrap();
    now.store(T0 + 3600 * SECOND, Ordering::SeqCst);
    store
        .events()
        .put(&sensor_event(SENSOR, 1), &stamp())
        .unwrap();

    now.store(T0 - 3600 * SECOND, Ordering::SeqCst);
    store.restore_from_backup(1).unwrap();
    let db = store.events();
    assert_eq!(index_rows(&db), [ArrivalKey::new(T0, backed_up)]);
    assert_eq!(db.latest_arrival().unwrap(), Some(T0));
    let key = db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap();
    assert_eq!(
        index_rows(&db),
        [ArrivalKey::new(T0, backed_up), ArrivalKey::new(T0 + 1, key)]
    );
}

#[test]
fn remove_before_removes_the_rows_of_the_records_it_removes() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let old: Vec<i128> = (0..3)
        .map(|offset| db.put(&sensor_event(SENSOR, offset), &stamp()).unwrap())
        .collect();
    let recent: Vec<i128> = (10..13)
        .map(|offset| db.put(&sensor_event(SENSOR, offset), &stamp()).unwrap())
        .collect();
    // A late old event, and a pre-epoch one.
    let late = db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    let pre_epoch = db
        .put(
            &raw_event_event(
                crate::event::fixture::at(-SECOND),
                SENSOR,
                conn_body(ip("192.0.2.1"), ip("198.51.100.1")),
            ),
            &stamp(),
        )
        .unwrap();
    assert_eq!(index_rows(&db).len(), 8);

    assert_eq!(db.remove_before(after(time(), 10)).unwrap(), 5);
    assert_eq!(record_keys(&db), recent);
    assert_eq!(index_event_keys(&db), recent);
    assert!(
        !index_event_keys(&db)
            .iter()
            .any(|key| old.contains(key) || [late, pre_epoch].contains(key))
    );

    let far_future = Timestamp::from_nanosecond(i128::from(i64::MAX) + 1).unwrap();
    assert_eq!(db.remove_before(far_future).unwrap(), 3);
    assert_eq!(index_rows(&db), Vec::new());
}

/// Checks that `db` holds exactly the records `keys`, given in their arrival
/// order, each with one index row.
fn assert_records_and_rows(db: &EventDb, keys: &[i128]) {
    assert_eq!(index_event_keys(db), keys);
    let mut records = record_keys(db);
    records.sort_unstable();
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    assert_eq!(records, sorted);
    let page = db.read_by_arrival(&all(), None, NO_CAP, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), keys);
}

/// Records of two customers that share the time, the detection model and
/// the sensor, before and after the epoch, are told apart by the customer.
#[test]
fn remove_by_customer_removes_the_rows_of_the_records_it_removes() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for time in [crate::event::fixture::at(-SECOND), time()] {
        for sensor in ["shared", "own"] {
            let mut event = sensor_event(sensor, 0);
            event.time = time;
            for _ in 0..3 {
                removed.push(db.put(&event, &stamp_of_customer(1)).unwrap());
                kept.push(db.put(&event, &stamp_of_customer(2)).unwrap());
            }
        }
    }
    let series = sensorless_series_event("7/192.0.2.1");
    removed.push(db.put(&series, &stamp_of_customer(1)).unwrap());
    kept.push(db.put(&series, &stamp_of_customer(2)).unwrap());
    assert_eq!(index_rows(&db).len(), 26);

    db.remove_by_customer(1).unwrap();
    assert_records_and_rows(&db, &kept);

    // Records stored later, some under the freed keys, are read once each,
    // after the ones kept.
    for _ in 0..3 {
        let key = db.put(&series, &stamp_of_customer(1)).unwrap();
        kept.push(key);
    }
    assert!(kept.iter().any(|key| removed.contains(key)));
    assert_records_and_rows(&db, &kept);
}

/// A removal that fails after some records leaves the others with their
/// rows, and the next one removes them.
#[test]
fn remove_by_customer_removes_what_a_failed_removal_left() {
    // A record and its row are two deletions, so this fills two batches and
    // begins a third.
    const EVENTS: i64 = 1_001;
    const EVENTS_PER_BATCH: usize = EVENT_DELETION_BATCH_SIZE / 2;

    let (_permit, store) = setup_store();
    let db = store.events();
    let mut kept = Vec::new();
    for offset in 0..EVENTS {
        let event = sensor_event(SENSOR, offset);
        db.put(&event, &stamp_of_customer(1)).unwrap();
        if offset % 100 == 0 {
            kept.push(db.put(&event, &stamp_of_customer(2)).unwrap());
        }
    }
    let total = record_keys(&db).len();

    REMOVAL_WRITES_LEFT.set(Some(1));
    let failed = db.remove_by_customer(1);
    REMOVAL_WRITES_LEFT.set(None);
    assert!(failed.is_err());
    let mut left = record_keys(&db);
    assert_eq!(left.len(), total - EVENTS_PER_BATCH);
    assert!(kept.iter().all(|key| left.contains(key)));
    left.sort_unstable();
    let mut rows = index_event_keys(&db);
    rows.sort_unstable();
    assert_eq!(rows, left);

    db.remove_by_customer(1).unwrap();
    assert_records_and_rows(&db, &kept);
    db.remove_by_customer(1).unwrap();
    assert_records_and_rows(&db, &kept);
}

/// Removes, through `remove`, the record of `removed` and keeps the one of
/// `retained`, stored after it for another customer; when the first batch of
/// deletions is written, stores `removed` again, which takes the key just
/// freed, and reads the index. Checks that the read and the store afterwards
/// have the retained record before the new one, each once.
fn check_a_freed_key_reused_during_a_removal(
    removed: &DetectionEvent,
    retained: &DetectionEvent,
    remove: impl FnOnce(&EventDb),
) {
    const RETAINED: u32 = 2;

    let (_permit, store) = setup_store();
    let db = store.events();
    let key_removed = db.put(removed, &stamp()).unwrap();
    let key_retained = db.put(retained, &stamp_of_customer(RETAINED)).unwrap();

    let (read_tx, read_rx) = mpsc::channel::<(i128, Vec<i128>)>();
    let read_tx = Mutex::new(Some(read_tx));
    let weak: Weak<Store> = Arc::downgrade(&store);
    let event = removed.clone();
    store.states.arrival().set_hook(Some(Arc::new(move |point| {
        if point != ArrivalHookPoint::Removed {
            return;
        }
        let Some(read_tx) = read_tx.lock().unwrap().take() else {
            return;
        };
        let store = weak.upgrade().unwrap();
        let db = store.events();
        let reused = db.put(&event, &stamp()).unwrap();
        let page = db.read_by_arrival(&all(), None, 10, NO_CAP).unwrap();
        read_tx.send((reused, event_keys(&page))).unwrap();
    })));
    remove(&db);
    store.states.arrival().set_hook(None);

    let (reused, read) = read_rx.recv().unwrap();
    assert_eq!(reused, key_removed, "the new record takes the freed key");
    assert_eq!(read, [key_retained, reused]);
    let page = db.read_by_arrival(&all(), None, 10, NO_CAP).unwrap();
    assert_eq!(event_keys(&page), [key_retained, reused]);
    assert_eq!(index_event_keys(&db), [key_retained, reused]);
}

#[test]
fn remove_before_leaves_no_row_to_name_a_record_stored_under_a_freed_key() {
    check_a_freed_key_reused_during_a_removal(
        &sensor_event(SENSOR, 0),
        &sensor_event(SENSOR, 10),
        |db| assert_eq!(db.remove_before(after(time(), 5)).unwrap(), 1),
    );
}

#[test]
fn remove_by_customer_leaves_no_row_to_name_a_record_stored_under_a_freed_key() {
    // The record stored while the removal runs is of the same customer, and
    // stays.
    check_a_freed_key_reused_during_a_removal(
        &sensor_event(SENSOR, 0),
        &sensor_event(SENSOR, 1),
        |db| db.remove_by_customer(STAMP_CUSTOMER).unwrap(),
    );
}

/// Runs `first`, which removes every record of customer 1 in three batches,
/// and, once its first batch is written, `second` beside it, which would
/// remove them too. While `first` is still running, stores two of the events
/// again for customer 2, and returns the store and the keys of these two, in
/// the order stored, once both removals are done.
///
/// The first of the two is the event of the last batch, stored after `second`
/// had time to run. Had it not waited, it would have freed that event's key,
/// and `first` would go on to remove the record stored there since and leave
/// its row. The other is an event of the second batch, stored under the key
/// that batch freed. Had `second` read the keys to remove before it waited, it
/// would remove that record.
fn run_two_removals_at_once(
    first: fn(&EventDb),
    second: fn(&EventDb),
) -> (DbGuard<'static>, Arc<Store>, [i128; 2]) {
    // A record and its row are two deletions, so this fills two batches and
    // leaves the last record for a third.
    const EVENTS_PER_BATCH: usize = EVENT_DELETION_BATCH_SIZE / 2;
    const EVENTS: usize = 2 * EVENTS_PER_BATCH + 1;
    // How long the second removal gets to show that it does not wait. If it
    // waits, as it has to, this elapses in full; too short a time could only
    // miss a defect, not report one.
    const GRACE: Duration = Duration::from_millis(500);

    let (permit, store) = setup_store();
    let db = store.events();
    let events: Vec<DetectionEvent> = (0..EVENTS)
        .map(|offset| sensor_event(SENSOR, i64::try_from(offset).unwrap()))
        .collect();
    let keys: Vec<i128> = events
        .iter()
        .map(|event| db.put(event, &stamp_of_customer(1)).unwrap())
        .collect();
    let of_last_batch = events[EVENTS - 1].clone();
    let of_second_batch = events[EVENTS_PER_BATCH].clone();

    let (removal_tx, removal_rx) = mpsc::channel();
    let (stored_tx, stored_rx) = mpsc::channel();
    let batches = AtomicUsize::new(0);
    let first_thread = std::thread::current().id();
    let weak: Weak<Store> = Arc::downgrade(&store);
    store.states.arrival().set_hook(Some(Arc::new(move |point| {
        if point != ArrivalHookPoint::Removed || std::thread::current().id() != first_thread {
            return;
        }
        let store = weak.upgrade().unwrap();
        let store_again = |event| {
            let key = store.events().put(event, &stamp_of_customer(2)).unwrap();
            stored_tx.send(key).unwrap();
        };
        match batches.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let (started_tx, started_rx) = mpsc::channel();
                let (done_tx, done_rx) = mpsc::channel();
                let removal = std::thread::spawn({
                    let store = Arc::clone(&store);
                    move || {
                        started_tx.send(()).unwrap();
                        second(&store.events());
                        // The receiver is gone if the removal waited.
                        let _ = done_tx.send(());
                    }
                });
                started_rx.recv().unwrap();
                let waited = done_rx.recv_timeout(GRACE).is_err();
                removal_tx.send((removal, waited)).unwrap();
                store_again(&of_last_batch);
            }
            1 => store_again(&of_second_batch),
            _ => {}
        }
    })));
    first(&db);
    let (removal, waited) = removal_rx.recv().unwrap();
    removal.join().unwrap();
    store.states.arrival().set_hook(None);

    let stored = [stored_rx.recv().unwrap(), stored_rx.recv().unwrap()];
    let mut rows = index_event_keys(&db);
    rows.sort_unstable();
    let mut records = record_keys(&db);
    records.sort_unstable();
    assert_eq!(
        rows, records,
        "each record has its row and no other is left"
    );
    assert!(waited, "the second removal waits for the first");
    assert_eq!(
        stored[1], keys[EVENTS_PER_BATCH],
        "the new record takes the freed key"
    );
    (permit, store, stored)
}

/// The expiry of events before the time every event of these tests precedes.
fn expire_all(db: &EventDb) {
    db.remove_before(after(time(), 3600)).unwrap();
}

fn remove_customer_1(db: &EventDb) {
    db.remove_by_customer(1).unwrap();
}

/// The events stored for another customer while the expiry runs are neither in
/// its snapshot nor of the customer removed after it, and stay.
#[test]
fn remove_by_customer_waits_for_a_removal_by_time() {
    let (_permit, store, stored) = run_two_removals_at_once(expire_all, remove_customer_1);
    assert_records_and_rows(&store.events(), &stored);
}

/// The events stored for another customer while the customer's are removed are
/// expired by the removal after it, with their rows.
#[test]
fn remove_before_waits_for_a_removal_by_customer() {
    let (_permit, store, _) = run_two_removals_at_once(remove_customer_1, expire_all);
    assert_records_and_rows(&store.events(), &[]);
}

/// A row before the cutoff whose record is already gone is removed with the
/// records, and a row of a record kept is not.
#[test]
fn remove_before_removes_a_row_left_without_its_record() {
    let (_permit, store) = setup_store();
    let db = store.events();
    let gone = db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    let kept = db.put(&sensor_event(SENSOR, 10), &stamp()).unwrap();
    db.inner.delete(gone.to_be_bytes()).unwrap();
    assert_eq!(index_event_keys(&db), [gone, kept]);

    assert_eq!(db.remove_before(after(time(), 5)).unwrap(), 0);
    assert_eq!(index_event_keys(&db), [kept]);
    assert_eq!(record_keys(&db), [kept]);
}

/// Returns the arrival time of the latest event, which a test expects to
/// have arrived.
fn latest(db: &EventDb) -> i64 {
    db.latest_arrival().unwrap().unwrap()
}

/// The latest arrival time follows the writes, and stays when the latest
/// event or all events are removed.
#[test]
fn the_latest_arrival_time_outlives_its_event() {
    const REMOVED: u32 = 2;

    let (_permit, store) = setup_store();
    let now = manual_clock(&store, T0);
    let db = store.events();
    assert_eq!(db.latest_arrival().unwrap(), None);

    db.put(&sensor_event("kept", 0), &stamp()).unwrap();
    assert_eq!(latest(&db), T0);
    now.fetch_add(SECOND, Ordering::SeqCst);
    // The latest to arrive is not the one with the latest time.
    db.put(&sensor_event("kept", -3600), &stamp()).unwrap();
    now.fetch_add(SECOND, Ordering::SeqCst);
    let removed = sensor_event("removed", 1);
    db.put(&removed, &stamp_of_customer(REMOVED)).unwrap();
    assert_eq!(latest(&db), T0 + 2 * SECOND);

    // An event already stored does not arrive again.
    now.fetch_add(SECOND, Ordering::SeqCst);
    assert_eq!(
        db.put_unless_stored(&removed, &stamp_of_customer(REMOVED))
            .unwrap(),
        PutOutcome::AlreadyStored
    );
    assert_eq!(latest(&db), T0 + 2 * SECOND);

    // The clock goes back, so that only the stored time keeps the next
    // arrival after it.
    now.store(T0, Ordering::SeqCst);
    db.remove_by_customer(REMOVED).unwrap();
    assert_eq!(index_rows(&db).last().unwrap().arrival(), T0 + SECOND);
    assert_eq!(latest(&db), T0 + 2 * SECOND);
    let key = db.put(&sensor_event("kept", 2), &stamp()).unwrap();
    let row = ArrivalKey::new(T0 + 2 * SECOND + 1, key);
    assert_eq!(index_rows(&db).last(), Some(&row));
    assert_eq!(latest(&db), row.arrival());

    assert_eq!(db.remove_before(after(time(), 3600)).unwrap(), 3);
    assert_eq!(index_rows(&db), []);
    assert_eq!(latest(&db), row.arrival());
    let key = db.put(&sensor_event("kept", 3), &stamp()).unwrap();
    let row = ArrivalKey::new(row.arrival() + 1, key);
    assert_eq!(index_rows(&db), [row]);
    assert_eq!(latest(&db), row.arrival());
}

/// A reopened store returns the time before its first write, also when the
/// events were removed before.
#[test]
fn the_latest_arrival_time_is_read_after_reopening() {
    let _permit = acquire_db_permit();
    let data_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let open = || Store::new(data_dir.path(), backup_dir.path(), None).unwrap();
    {
        let store = open();
        manual_clock(&store, T0);
        assert_eq!(store.events().latest_arrival().unwrap(), None);
    }
    {
        let store = open();
        manual_clock(&store, T0);
        let db = store.events();
        assert_eq!(db.latest_arrival().unwrap(), None);
        db.put(&sensor_event(SENSOR, 0), &stamp()).unwrap();
    }
    {
        let store = open();
        manual_clock(&store, T0 - SECOND);
        let db = store.events();
        assert_eq!(latest(&db), T0);
        db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
        assert_eq!(latest(&db), T0 + 1);
        assert_eq!(db.remove_before(after(time(), 3600)).unwrap(), 2);
    }
    let store = open();
    manual_clock(&store, T0 - SECOND);
    let db = store.events();
    assert_eq!(latest(&db), T0 + 1);
    db.put(&sensor_event(SENSOR, 2), &stamp()).unwrap();
    assert_eq!(latest(&db), T0 + 2);
}

/// While a write is stamped but not committed, the read returns without
/// waiting for it, and the time returned is before the one stamped.
#[test]
fn the_latest_arrival_time_is_before_that_of_a_write_in_progress() {
    let (_permit, store) = setup_store();
    let now = manual_clock(&store, T0);
    let (stamped_tx, stamped_rx) = mpsc::channel::<i64>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    store.states.arrival().set_hook(Some(Arc::new(move |point| {
        if let ArrivalHookPoint::Stamped(arrival) = point {
            stamped_tx.send(arrival).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        }
    })));

    let store: &Store = &store;
    let db = store.events();
    let mut committed = None;
    for offset in 0..3 {
        let stamped = std::thread::scope(|scope| {
            let write = scope.spawn(move || {
                store
                    .events()
                    .put(&sensor_event(SENSOR, offset), &stamp())
                    .unwrap()
            });
            let stamped = stamped_rx.recv().unwrap();
            // The time the caller would read from a clock is after the one
            // stamped.
            now.fetch_add(SECOND, Ordering::SeqCst);
            // The first write is in progress on an empty store.
            let during = db.latest_arrival();
            let readable = index_rows(&db);
            release_tx.send(()).unwrap();
            write.join().unwrap();

            assert_eq!(during.unwrap(), committed);
            assert_eq!(readable.last().map(ArrivalKey::arrival), committed);
            stamped
        });
        assert!(committed.is_none_or(|before| before < stamped));
        assert_eq!(index_rows(&db).last().unwrap().arrival(), stamped);
        committed = db.latest_arrival().unwrap();
        assert_eq!(committed, Some(stamped));
    }
    store.states.arrival().set_hook(None);
}

/// Beside several writers, every event readable before a call has an arrival
/// time of at most the one returned, and every event not yet readable after
/// it a greater one.
#[test]
fn the_latest_arrival_time_divides_the_events_beside_writers() {
    const WRITERS: i64 = 3;
    const WRITES: i64 = 40;

    let (_permit, store) = setup_store();
    let store: &Store = &store;
    let total = usize::try_from(WRITERS * WRITES).unwrap();
    let reads = std::thread::scope(|scope| {
        for writer in 0..WRITERS {
            scope.spawn(move || {
                for write in 0..WRITES {
                    let event = sensor_event(SENSOR, writer * WRITES + write);
                    store.events().put(&event, &stamp()).unwrap();
                }
            });
        }
        let db = store.events();
        let mut reads = Vec::new();
        loop {
            let before = index_rows(&db).last().map(ArrivalKey::arrival);
            let latest = db.latest_arrival().unwrap();
            let readable_after = index_rows(&db).len();
            reads.push((before, latest, readable_after));
            if readable_after == total {
                break;
            }
        }
        reads
    });

    // Rows are committed in key order, so those readable at a time are the
    // first ones.
    let rows = index_rows(&store.events());
    assert_eq!(rows.len(), total);
    for (before, latest, readable_after) in reads {
        assert!(before <= latest, "{before:?} {latest:?}");
        if let Some(later) = rows.get(readable_after) {
            assert!(latest < Some(later.arrival()), "{latest:?} {later:?}");
        }
    }
}

/// `None` would say that no event is stored, so events stored with no
/// arrival time, or an unreadable one, are an error.
#[test]
fn the_latest_arrival_time_is_an_error_when_stored_events_have_none() {
    let fixture = UnreadableLastArrival::new();
    let db = fixture.store.events();
    let error = db.latest_arrival().unwrap_err();
    assert!(format!("{error:#}").contains("must be 8 bytes, got 3"));

    let meta = db.inner.cf_handle(META).unwrap();
    db.inner
        .delete_cf(meta, LAST_DETECTION_EVENT_ARRIVAL)
        .unwrap();
    let error = db.latest_arrival().unwrap_err();
    assert!(format!("{error:#}").contains("without an arrival time"));

    // The next event to arrive has one.
    db.put(&sensor_event(SENSOR, 1), &stamp()).unwrap();
    assert_eq!(latest(&db), index_rows(&db).last().unwrap().arrival());
}
