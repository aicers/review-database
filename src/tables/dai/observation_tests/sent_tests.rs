//! Tests of what tells how long a device was silent: when an address sent something
//! itself, and what a sensor has watched since a time.

use super::super::cut_slot::{CutSlotRow, cut_slot_key};
use super::super::ip_sent::{SENT_KINDS, ip_sent_key};
use super::super::observation::gap_key;
use super::super::watched_time::record_gap_key;
use super::*;

const SLOT: i64 = 5 * MINUTE;
const ADDR: &str = "10.0.0.9";
const SENT: &str = super::super::super::DAI_IP_SENT;
const RECORD_GAPS: &str = super::super::super::DAI_RECORD_GAPS;

fn seen(body: DaiObservationBody, first: i64, last: i64) -> DaiObservation {
    DaiObservation {
        first_seen: first,
        last_seen: last,
        count: 1,
        body,
        channel: None,
    }
}

fn of_side(addr: &str, side: DaiSide, last: i64) -> DaiObservation {
    let body = DaiObservationBody::IpActivity { ip: ip(addr), side };
    seen(body, last, last)
}

fn service(addr: &str, port: u16, last: i64) -> DaiObservation {
    let body = DaiObservationBody::Service {
        server_ip: ip(addr),
        port,
        proto: 6,
        external_client: false,
    };
    seen(body, last, last)
}

/// A store with cursors of every customer sensor from [`NOON`] on.
fn collecting() -> Fixture {
    let f = setup();
    f.cursors(&["all"], at(0));
    f
}

impl Fixture {
    fn home_site(&self) -> String {
        self.store.ensure_default_site(CUSTOMER).unwrap()
    }

    fn send(&self, sensor: &str, kind: Kind, slot: i64, observations: Vec<DaiObservation>) {
        self.stored(&self.batch(sensor, kind, slot, observations), slot + SLOT);
    }

    /// Stores an empty slot of [`A`] with the last record time `last`.
    fn record_at(&self, slot: i64, last: Option<i64>) {
        let mut batch = self.batch(A, Kind::DnsName, slot, Vec::new());
        batch.last_record_time = last;
        self.stored(&batch, slot + SLOT);
    }

    fn put<T: serde::Serialize>(&self, family: &str, key: &[u8], value: &T) {
        let db = self.store.states.db();
        let value = super::super::super::serialize(value).unwrap();
        db.put_cf(db.cf_handle(family).unwrap(), key, value)
            .unwrap();
    }

    /// Returns when `sensor` last recorded what `addr` sent at `site`.
    fn sent_at(&self, customer: u32, site: &str, addr: &str, sensor: &str) -> Option<i64> {
        let key = ip_sent_key(customer, site, ip(addr), sensor);
        let dai = self.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.ip_sent, &key))
            .unwrap()
    }

    /// Returns when [`A`] last recorded what `addr` sent at the default site.
    fn sent(&self, addr: &str) -> Option<i64> {
        self.sent_at(CUSTOMER, &self.home_site(), addr, A)
    }

    fn record_gaps(&self, sensor: &str) -> Vec<(i64, i64)> {
        let dai = self.dai();
        dai.read(|txn| dai.record_gaps_in(txn, sensor)).unwrap()
    }

    /// Returns how long [`A`] has watched for [`CUSTOMER`] since `time`, in minutes.
    fn watched(&self, time: i64) -> i64 {
        let dai = self.dai();
        let watched = dai
            .read(|txn| dai.watched_time_in(txn, CUSTOMER, A))
            .unwrap();
        watched.map_or(0, |watched| watched.since(time) / MINUTE)
    }

    /// Sets the last record time of [`A`] and its cursors of the kinds that count.
    fn set_ends(&self, last_record_time: Option<i64>, cursors: [Option<i64>; 2]) {
        let dai = self.dai();
        dai.write(|txn| {
            let mut state = dai.sensor_state_for_update(txn, A)?;
            state.last_record_time = last_record_time;
            dai.put_sensor_state(txn, A, &state)?;
            for (kind, cursor) in SENT_KINDS.into_iter().zip(cursors) {
                match cursor {
                    Some(cursor) => dai.put_cursor(txn, A, kind, &CursorRow::at(cursor)?)?,
                    None => Dai::delete_row(txn, &dai.cursors, &pair_key(A, kind))?,
                }
            }
            Ok(())
        })
        .unwrap();
    }
}

// ---- What an address sent ----

#[test]
fn what_an_address_sends_and_nothing_else_widens_its_row() {
    let f = collecting();
    f.send(
        A,
        Kind::IpActivity,
        at(0),
        vec![
            of_side("10.0.0.1", DaiSide::Client, at(1)),
            of_side("10.0.0.2", DaiSide::Server, at(1)),
        ],
    );
    f.send(
        A,
        Kind::Service,
        at(0),
        vec![service("10.0.0.3", 80, at(2))],
    );
    f.send(A, Kind::DnsName, at(0), vec![dns("x", at(1), at(2), 1)]);
    f.send(A, Kind::DhcpLease, at(0), vec![lease(at(1), None)]);
    let arp = DaiObservationBody::ArpPair {
        ip: ip("10.0.0.6"),
        mac: [2, 0, 0, 0, 0, 6],
        vlan: None,
        gratuitous: false,
    };
    f.send(A, Kind::ArpPair, at(0), vec![seen(arp, at(1), at(1))]);
    assert_eq!(f.sent("10.0.0.1"), Some(at(1)));
    assert_eq!(f.sent("10.0.0.3"), Some(at(2)));
    assert_eq!(f.rows(SENT).len(), 2);
    // The address activity goes on by both sides.
    assert_eq!(f.rows(super::super::super::DAI_IP_ACTIVITY).len(), 2);
}

#[test]
fn the_latest_time_stays_whatever_the_order_of_the_slots() {
    let f = collecting();
    let client = |last| vec![of_side(ADDR, DaiSide::Client, last)];
    f.send(A, Kind::IpActivity, at(10), client(at(11)));
    assert_eq!(f.sent(ADDR), Some(at(11)));
    // An earlier slot stored later, and one of the other kind.
    f.send(A, Kind::IpActivity, at(0), client(at(1)));
    f.send(A, Kind::Service, at(5), vec![service(ADDR, 80, at(6))]);
    assert_eq!(f.sent(ADDR), Some(at(11)));
    f.send(A, Kind::Service, at(10), vec![service(ADDR, 80, at(12))]);
    assert_eq!(f.sent(ADDR), Some(at(12)));
    // Several observations of one send that name the address.
    let mut several = client(at(16));
    several.push(DaiObservation {
        channel: channel("p1", None),
        ..of_side(ADDR, DaiSide::Client, at(18))
    });
    several.push(DaiObservation {
        channel: channel("p2", None),
        ..of_side(ADDR, DaiSide::Client, at(17))
    });
    f.send(A, Kind::IpActivity, at(15), several);
    assert_eq!(f.sent(ADDR), Some(at(18)));
    // Another sensor has a row of its own.
    f.send(B, Kind::IpActivity, at(0), client(at(2)));
    let site = f.home_site();
    assert_eq!(f.sent_at(CUSTOMER, &site, ADDR, B), Some(at(2)));
    assert_eq!(f.sent(ADDR), Some(at(18)));
    assert_eq!(f.rows(SENT).len(), 2);
}

#[test]
fn an_old_slot_widens_too_and_a_filtered_observation_does_not() {
    let f = collecting();
    let old = at(0) - 8 * DAY;
    let batch = f.batch(
        A,
        Kind::IpActivity,
        old,
        vec![of_side(ADDR, DaiSide::Client, old + 1)],
    );
    f.stored(&batch, at(5));
    assert_eq!(f.sent(ADDR), Some(old + 1));
    // Its time is outside of the slot, or its body is not of the kind.
    let outside = of_side("10.0.0.1", DaiSide::Client, at(6));
    f.send(A, Kind::IpActivity, at(0), vec![outside]);
    f.send(
        A,
        Kind::DnsName,
        at(0),
        vec![service("10.0.0.2", 80, at(1))],
    );
    assert_eq!(f.rows(SENT).len(), 1);
    // A send that is not finished.
    let mut batch = f.batch(
        A,
        Kind::IpActivity,
        at(5),
        vec![of_side(ADDR, DaiSide::Client, at(6))],
    );
    batch.part_count = 2;
    f.store(&batch, at(11));
    assert_eq!(f.sent(ADDR), Some(old + 1));
}

#[test]
fn the_site_is_that_of_the_channel() {
    let f = collecting();
    let default = f.home_site();
    let listed = ChannelMember {
        sensor: A.to_string(),
        input_port: "p1".to_string(),
        channel_vlan: None,
    };
    let branch = f
        .dai()
        .create_site(CUSTOMER, "Branch", &[], &[listed], &at(1))
        .unwrap();
    let of = |input_port, last| DaiObservation {
        channel: channel(input_port, None),
        ..of_side(ADDR, DaiSide::Client, last)
    };
    // The site takes effect at 12:05.
    f.send(A, Kind::IpActivity, at(0), vec![of("p1", at(1))]);
    assert_eq!(f.sent_at(CUSTOMER, &default, ADDR, A), Some(at(1)));
    f.send(
        A,
        Kind::IpActivity,
        at(5),
        vec![of("p1", at(6)), of("p2", at(7))],
    );
    assert_eq!(f.sent_at(CUSTOMER, &branch, ADDR, A), Some(at(6)));
    assert_eq!(f.sent_at(CUSTOMER, &default, ADDR, A), Some(at(7)));
}

// ---- Record gaps ----

#[test]
fn a_step_of_more_than_an_hour_leaves_a_record_gap() {
    let f = collecting();
    f.record_at(at(0), None);
    // The first one.
    f.record_at(at(5), Some(at(0)));
    assert_eq!(f.record_gaps(A), []);
    f.record_at(at(10), Some(at(60)));
    assert_eq!(f.record_gaps(A), []);
    let last = at(120) + 1;
    f.record_at(at(15), Some(last));
    assert_eq!(f.record_gaps(A), [(at(60), last)]);
    // One that goes back, or has none, changes nothing, and the next step is counted
    // from the latest.
    f.record_at(at(20), Some(at(0)));
    f.record_at(at(25), None);
    f.record_at(at(30), Some(last + HOUR));
    assert_eq!(f.record_gaps(A), [(at(60), last)]);
    f.record_at(at(35), Some(last + 3 * HOUR));
    assert_eq!(
        f.record_gaps(A),
        [(at(60), last), (last + HOUR, last + 3 * HOUR)]
    );
    assert_eq!(f.record_gaps(B), []);
}

#[test]
fn the_first_record_time_after_a_move_leaves_no_record_gap() {
    let f = collecting();
    f.set_enabled(OTHER, true, at(-60));
    f.record_at(at(0), Some(at(4)));
    change_node(&f, "a", OTHER, at(6));
    f.record_at(at(10), Some(at(12)));
    f.record_at(at(10) + 5 * HOUR, Some(at(12) + 5 * HOUR));
    assert_eq!(f.record_gaps(A), [(at(12), at(12) + 5 * HOUR)]);
    change_node(&f, "a", CUSTOMER, at(12) + 6 * HOUR);
    f.record_at(at(20) + 6 * HOUR, Some(at(20) + 6 * HOUR));
    assert_eq!(f.record_gaps(A).len(), 1);
}

#[test]
fn turning_device_identification_on_leaves_a_record_gap_up_to_the_cursors() {
    let on = at(63);
    let switch = |f: &Fixture| {
        f.set_enabled(CUSTOMER, false, at(61));
        f.set_enabled(CUSTOMER, true, on);
    };
    for (last, cursors, expected) in [
        // Up to date, so that the gap is short.
        (Some(at(59)), [at(60), at(60)], vec![(at(59), at(60))]),
        (Some(at(62)), [at(55), at(60)], vec![(at(55), at(60))]),
        (Some(at(62)), [at(60), at(60)], vec![]),
        // Behind, in each of the three.
        (Some(at(62)), [at(-500), at(60)], vec![(at(-500), at(60))]),
        (Some(at(62)), [at(60), at(-500)], vec![(at(-500), at(60))]),
        (Some(at(-500)), [at(60), at(60)], vec![(at(-500), at(60))]),
        (None, [at(60), at(60)], vec![]),
    ] {
        let f = collecting();
        f.set_ends(last, cursors.map(Some));
        switch(&f);
        assert_eq!(f.record_gaps(A), expected, "{last:?} {cursors:?}");
        for kind in SENT_KINDS {
            assert_eq!(f.row(A, kind).unwrap().cursor, at(60));
        }
    }
    let f = collecting();
    f.set_ends(Some(at(0)), [Some(at(0)), None]);
    switch(&f);
    assert_eq!(f.record_gaps(A), []);
    drop(f);
    // Turning a kind on, or saving the settings, moves none of the two.
    let f = collecting();
    f.set_ends(Some(at(0)), [Some(at(0)); 2]);
    let mut update = settings_update(true);
    update.observation_kinds.push(Kind::SynFingerprint);
    let revision = f.dai().settings(CUSTOMER).unwrap().revision;
    f.dai()
        .set_settings(CUSTOMER, revision, &update, &on)
        .unwrap();
    assert!(f.row(A, Kind::SynFingerprint).is_some());
    assert_eq!(f.record_gaps(A), []);
}

#[test]
fn of_two_record_gaps_with_one_start_the_later_end_stays() {
    for (stored, expected) in [(at(30), at(60)), (at(90), at(90))] {
        let f = collecting();
        f.set_ends(Some(at(0)), [Some(at(0)); 2]);
        f.put(RECORD_GAPS, &record_gap_key(A, at(0)), &stored);
        f.set_enabled(CUSTOMER, false, at(61));
        f.set_enabled(CUSTOMER, true, at(63));
        assert_eq!(f.record_gaps(A), [(at(0), expected)]);
    }
}

// ---- The watched time ----

#[test]
fn the_watched_time_ends_with_the_first_of_its_values() {
    let f = collecting();
    let end = at(600);
    f.set_ends(Some(end), [Some(end); 2]);
    assert_eq!(f.watched(at(0)), 600);
    assert_eq!(f.watched(end), 0);
    f.set_ends(Some(end), [Some(at(300)), Some(end)]);
    assert_eq!(f.watched(at(0)), 300);
    f.set_ends(Some(end), [Some(end), Some(at(300))]);
    assert_eq!(f.watched(at(0)), 300);
    f.set_ends(Some(at(200)), [Some(end); 2]);
    assert_eq!(f.watched(at(0)), 200);
    for (last, cursors) in [
        (None, [Some(end); 2]),
        (Some(end), [None, Some(end)]),
        (Some(end), [Some(end), None]),
    ] {
        f.set_ends(last, cursors);
        assert_eq!(f.watched(at(0)), 0);
    }
}

#[test]
fn what_is_missing_does_not_count_as_watched() {
    let gap = |f: &Fixture, customer, kind, from, to| {
        let key = gap_key(customer, A, kind, at(from));
        f.put(
            super::super::super::DAI_SENSOR_GAPS,
            &key,
            &GapRow::everywhere(at(to)),
        );
    };
    let cut = |f: &Fixture, customer, kind, slot, left_out| {
        let row = CutSlotRow {
            left_out,
            left_out_one_device: 1,
            counted_from: at(slot),
        };
        f.put(
            super::super::super::DAI_CUT_SLOTS,
            &cut_slot_key(customer, A, kind, at(slot)),
            &row,
        );
    };
    let f = collecting();
    f.set_ends(Some(at(600)), [Some(at(600)); 2]);
    // Of other kinds, of another customer, of another sensor and of one device alone.
    gap(&f, CUSTOMER, Kind::DnsName, 0, 60);
    gap(&f, OTHER, Kind::IpActivity, 0, 60);
    cut(&f, CUSTOMER, Kind::DnsName, 0, 1);
    cut(&f, OTHER, Kind::Service, 0, 1);
    cut(&f, CUSTOMER, Kind::Service, 0, 0);
    f.put(RECORD_GAPS, &record_gap_key(B, at(0)), &at(60));
    assert_eq!(f.watched(at(0)), 600);
    // One of each sort, apart from each other.
    gap(&f, CUSTOMER, Kind::IpActivity, 100, 120);
    assert_eq!(f.watched(at(0)), 580);
    gap(&f, CUSTOMER, Kind::Service, 130, 140);
    assert_eq!(f.watched(at(0)), 570);
    cut(&f, CUSTOMER, Kind::IpActivity, 200, 1);
    cut(&f, CUSTOMER, Kind::Service, 210, 1);
    assert_eq!(f.watched(at(0)), 560);
    f.put(RECORD_GAPS, &record_gap_key(A, at(300)), &at(360));
    assert_eq!(f.watched(at(0)), 500);
    // Those that overlap count once.
    cut(&f, CUSTOMER, Kind::Service, 200, 1);
    gap(&f, CUSTOMER, Kind::Service, 110, 130);
    gap(&f, CUSTOMER, Kind::IpActivity, 350, 370);
    assert_eq!(f.watched(at(0)), 480);
    // One that began before the time asked for, and one that reaches past the end.
    assert_eq!(f.watched(at(330)), 230);
    f.put(RECORD_GAPS, &record_gap_key(A, at(590)), &at(900));
    assert_eq!(f.watched(at(330)), 220);
}

// ---- Retention and deletion ----

#[test]
fn retention_deletes_what_is_older_than_its_period() {
    let f = collecting();
    let now = at(0);
    let site = f.home_site();
    // CUSTOMER has 180 days, whatever the sensor is.
    let start = now - 180 * DAY;
    let sent = |customer, sensor, time| {
        f.put(SENT, &ip_sent_key(customer, &site, ip(ADDR), sensor), &time);
    };
    sent(CUSTOMER, A, start);
    sent(CUSTOMER, B, start - 1);
    sent(CUSTOMER, D, start - 1);
    let oldest = now - 365 * DAY;
    f.put(RECORD_GAPS, &record_gap_key(A, oldest - DAY), &(oldest - 1));
    f.put(RECORD_GAPS, &record_gap_key(A, oldest - HOUR), &oldest);
    f.put(
        RECORD_GAPS,
        &record_gap_key(GONE, oldest - DAY),
        &(oldest - 1),
    );
    let others = f.dump();
    f.store.dai().apply_whole_retention(now).unwrap();
    assert_eq!(f.dump(), others);
    assert_eq!(f.rows(SENT).len(), 1);
    assert_eq!(f.sent(ADDR), Some(start));
    assert_eq!(f.record_gaps(A), [(oldest - HOUR, oldest)]);
    assert_eq!(f.record_gaps(GONE), []);
}

#[test]
fn a_deletion_takes_the_rows_of_the_customer_and_of_its_sensors() {
    let f = collecting();
    f.set_enabled(OTHER, true, at(-60));
    f.cursors(&["all"], at(0));
    for sensor in [A, C, D] {
        let sent = vec![of_side(ADDR, DaiSide::Client, at(1))];
        f.send(sensor, Kind::IpActivity, at(0), sent);
        f.put(RECORD_GAPS, &record_gap_key(sensor, at(-90)), &at(-10));
    }
    // C is the other customer's by now, so its cursors stay, and so do its gaps.
    change_node(&f, "c", OTHER, at(6));
    let of_other = |family| -> Vec<RawRow> {
        let rows = f.rows(family).into_iter();
        rows.filter(|(key, _)| key.starts_with(&customer_key(OTHER)))
            .collect()
    };
    let kept = of_other(SENT);
    assert_eq!((kept.len(), f.rows(SENT).len()), (1, 3));
    f.store
        .delete_dai_customer(CUSTOMER, &[C.to_string()])
        .unwrap();
    assert_eq!(f.rows(SENT), kept);
    assert_eq!(f.record_gaps(A), []);
    for sensor in [C, D] {
        assert_eq!(f.record_gaps(sensor), [(at(-90), at(-10))], "{sensor}");
        assert!(f.row(sensor, Kind::IpActivity).is_some());
    }
}
