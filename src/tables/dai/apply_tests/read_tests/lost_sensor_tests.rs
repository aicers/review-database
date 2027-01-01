//! Tests of the reads after a customer lost a sensor to another customer: its
//! evidence gaps stay, and nothing of the other customer shows.

use super::channel_tests::{channel, outcome, query};
use super::*;
use crate::{DaiCollectionStatus, NodeUpdate};

mod settings_tests;

/// The time the sensors are given away at in most tests, in the middle of a slot.
pub(super) const LOSS: i64 = NOON + 62 * MINUTE;
/// The border of a move at [`LOSS`].
const BORDER: i64 = NOON + 65 * MINUTE;
const THREE: [(&str, &str); 3] = [("a", A), ("b", B), ("c", C)];
/// The always-on kinds that decide an evidence gap.
const EVIDENCE: [Kind; 2] = [Kind::DhcpLease, Kind::Kerberos];

/// How a test gives a sensor to another customer.
#[derive(Clone, Copy, Debug)]
enum Via {
    Update,
    RemoveAndPut,
}

fn node_of(f: &Fixture, name: &str) -> Node {
    let nodes = f.store.node_map();
    nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap()
}

fn remove(f: &Fixture, name: &str, time: i64) {
    let mut nodes = f.store.node_map();
    nodes.set_clock(time);
    nodes.remove(node_of(f, name).id).unwrap();
}

fn put(f: &Fixture, name: &str, customer: u32, time: i64) {
    let mut nodes = f.store.node_map();
    nodes.set_clock(time);
    let host = format!("{name}.example");
    nodes.put(&node(name, customer, &host)).unwrap();
}

/// Writes the node named `name` as `edit` leaves its applied profile, at `time`.
fn edit(f: &Fixture, name: &str, time: i64, edit: impl FnOnce(&mut NodeProfile)) {
    let old = node_of(f, name);
    let mut new = old.clone();
    edit(new.profile.as_mut().unwrap());
    let mut nodes = f.store.node_map();
    nodes.set_clock(time);
    let id = old.id;
    nodes
        .update(id, &NodeUpdate::from(old), &NodeUpdate::from(new))
        .unwrap();
}

fn give_by(f: &Fixture, via: Via, name: &str, customer: u32, time: i64) {
    match via {
        Via::Update => edit(f, name, time, |profile| profile.customer_id = customer),
        Via::RemoveAndPut => {
            remove(f, name, time);
            put(f, name, customer, time);
        }
    }
}

pub(super) fn give(f: &Fixture, name: &str, customer: u32, time: i64) {
    give_by(f, Via::Update, name, customer, time);
}

/// Turns device identification of [`OTHER`] on or off, with `kinds` on.
fn switch_other(f: &Fixture, is_on: bool, kinds: Vec<Kind>) {
    let update = DaiSettingsUpdate {
        device_account_identification: is_on,
        observation_kinds: kinds,
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 180 * 86_400,
        kerberos_preauth_realms: Vec::new(),
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    let revision = f.dai().settings(OTHER).unwrap().revision;
    f.dai()
        .set_settings(OTHER, revision, &update, &m(-60))
        .unwrap();
}

/// Returns a store with [`A`] listed by the second site, a channel of [`B`] in it
/// and [`C`] in the default site, listed by none, and both sites. [`OTHER`] has
/// device identification on if `other_on`.
pub(super) fn three(other_on: bool) -> (Fixture, String, String) {
    let f = setup();
    put(&f, "c", CUSTOMER, m(-600));
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f
        .dai()
        .create_site(
            CUSTOMER,
            "east",
            &[A.to_string()],
            &[channel(B)],
            &m(-20 * 24 * 60),
        )
        .unwrap();
    switch_other(
        &f,
        other_on,
        DaiSettings::default().enabled_observation_kinds(),
    );
    (f, default, east)
}

/// Gives `sensor` cursors of O1, O4 and O5 at `cursor`, each with a finished send,
/// and the last received record time `last`.
fn collected(f: &Fixture, sensor: &str, cursor: i64, last: i64) {
    for kind in EVIDENCE.into_iter().chain([Kind::Ntlm]) {
        set_cursor(f, sensor, kind, cursor, true);
    }
    set_last_record(f, sensor, last);
}

fn resolved(f: &Fixture, site: &str, times: &[i64], now: i64) -> Vec<DaiResolveAnswer> {
    let items: Vec<_> = times
        .iter()
        .map(|time| at(Some(site), "10.0.0.77", *time))
        .collect();
    let options = crate::DaiResolveOptions {
        with_explanation: true,
        ..Default::default()
    };
    f.store
        .dai_resolve(CUSTOMER, &items, options, now)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

/// Returns whether the answer of [`CUSTOMER`] at `site` is an evidence gap at each
/// of `times`, for an address without a device.
pub(super) fn gaps(f: &Fixture, site: &str, times: &[i64], now: i64) -> Vec<bool> {
    resolved(f, site, times, now)
        .iter()
        .map(|answer| answer.kind == DaiSubjectKind::EvidenceGap)
        .collect()
}

/// Returns the sensors the causes of the evidence gap at `time` name.
fn gap_sensors(f: &Fixture, site: &str, time: i64, now: i64) -> BTreeSet<String> {
    resolved(f, site, &[time], now)
        .remove(0)
        .explanation
        .unwrap()
        .gap_causes
        .into_iter()
        .map(|cause| match cause {
            DaiGapCause::AfterComparedTime { sensor, .. }
            | DaiGapCause::SkippedByCatchup { sensor, .. }
            | DaiGapCause::ObservationsLeftOut { sensor, .. } => sensor,
        })
        .collect()
}

/// Every minute from 11:00 to before `end`, with the times next to each.
fn minutes_before(end: i64) -> Vec<i64> {
    (-60..=(end - NOON) / MINUTE)
        .map(m)
        .flat_map(|time| [time - 1, time, time + 1])
        .filter(|time| *time < end)
        .chain([end - 1])
        .collect()
}

fn status(f: &Fixture, customer: u32, now: i64) -> DaiCollectionStatus {
    f.store.dai_collection_status(customer, now).unwrap()
}

/// Returns the (sensor, kind, start, end) of the gaps the status of `customer` has.
pub(super) fn status_gaps(f: &Fixture, customer: u32, now: i64) -> Vec<(String, Kind, i64, i64)> {
    status(f, customer, now)
        .catchup_gaps
        .into_iter()
        .map(|gap| (gap.sensor, gap.kind, gap.start, gap.end))
        .collect()
}

fn status_sensors(f: &Fixture, customer: u32, now: i64) -> Vec<String> {
    let sensors = status(f, customer, now).sensors;
    sensors.into_iter().map(|sensor| sensor.sensor).collect()
}

/// The gaps `[start, end)` of `sensor` of each of [`EVIDENCE`].
fn each_kind(sensor: &str, start: i64, end: i64) -> Vec<(String, Kind, i64, i64)> {
    EVIDENCE
        .into_iter()
        .map(|kind| (sensor.to_string(), kind, start, end))
        .collect()
}

fn gap_rows(f: &Fixture, customer: u32) -> [Vec<RawRow>; 2] {
    [
        super::super::super::super::DAI_SENSOR_GAPS,
        super::super::super::super::DAI_SENSOR_DEPARTURES,
    ]
    .map(|family| f.rows_of(family, customer))
}

/// Has the agent of [`OTHER`] send the slot at `slot` of `sensor`.
fn other_sends(f: &Fixture, sensor: &str, slot: i64) {
    f.store
        .dai_cursors(&[sensor.to_string()], slot + 6 * MINUTE)
        .unwrap();
    send(
        f,
        sensor,
        Kind::DhcpLease,
        slot,
        slot,
        None,
        slot + 6 * MINUTE,
    );
}

#[test]
fn the_status_of_the_earlier_customer_has_its_gaps_and_nothing_of_the_other() {
    for (via, other_on) in [
        (Via::Update, true),
        (Via::Update, false),
        (Via::RemoveAndPut, true),
    ] {
        let (f, _, _) = three(other_on);
        for (_, sensor) in THREE {
            collected(&f, sensor, LOSS, LOSS);
            set_gap(&f, sensor, Kind::DhcpLease, m(-30), m(-20));
        }
        let own = status_gaps(&f, CUSTOMER, LOSS);
        assert_eq!(own.len(), 3);
        for (name, _) in THREE {
            give_by(&f, via, name, OTHER, LOSS);
        }

        let now = m(90);
        assert_eq!(status_gaps(&f, CUSTOMER, now), own);
        assert_none(&status_sensors(&f, CUSTOMER, now));
        let of_other = status_sensors(&f, OTHER, now);
        for (_, sensor) in THREE {
            assert!(of_other.contains(&sensor.to_string()), "{sensor}");
        }
        for sensor in status(&f, OTHER, now).sensors {
            assert_eq!(sensor.last_record_time, None);
            assert!(sensor.cursors.iter().all(|c| c.cursor >= BORDER));
        }
        assert_none(&status_gaps(&f, OTHER, now));

        if other_on {
            let before = status(&f, CUSTOMER, now);
            let answers = |site: &DaiSite| gaps(&f, &site.token, &minutes_before(now), now);
            let sites = f.store.dai_sites(CUSTOMER).unwrap();
            let answered: Vec<_> = sites.iter().map(answers).collect();
            for (_, sensor) in THREE {
                other_sends(&f, sensor, BORDER);
                // One that skips time writes a gap of its own.
                send(&f, sensor, Kind::Kerberos, m(80), m(80), Some(m(75)), m(86));
            }
            assert_eq!(status(&f, CUSTOMER, now), before);
            assert_eq!(sites.iter().map(answers).collect::<Vec<_>>(), answered);
            assert_eq!(status_gaps(&f, OTHER, now).len(), 3);
        }
    }
}

/// What holds a sensor back 20 minutes before it is lost.
#[derive(Clone, Copy, Debug)]
enum Held {
    Cursor,
    Pending,
    LastRecord,
}

#[test]
fn what_was_not_delivered_stays_an_evidence_gap() {
    let since = LOSS - 22 * MINUTE;
    for held in [Held::Cursor, Held::Pending, Held::LastRecord] {
        for (via, other_on) in [
            (Via::Update, true),
            (Via::Update, false),
            (Via::RemoveAndPut, true),
        ] {
            let (f, default, east) = three(other_on);
            for (name, sensor) in THREE {
                let (cursor, last) = match held {
                    Held::Cursor => (since, LOSS),
                    Held::Pending => (LOSS, LOSS),
                    Held::LastRecord => (LOSS, since),
                };
                // The others have nothing missing, so each sensor is on its own.
                for (_, other) in THREE {
                    collected(&f, other, LOSS, LOSS);
                }
                collected(&f, sensor, cursor, last);
                if matches!(held, Held::Pending) {
                    set_earliest(&f, sensor, Kind::Kerberos, since);
                }
                let own_site = if sensor == A { &east } else { &default };
                let times = minutes_before(LOSS);
                let before = gaps(&f, own_site, &times, LOSS);
                assert_eq!(
                    before,
                    times.iter().map(|time| *time > since).collect::<Vec<_>>()
                );

                give_by(&f, via, name, OTHER, LOSS);
                let context = format!("{held:?} {via:?} {other_on} {sensor}");
                for now in [LOSS, NOW + DAY] {
                    assert_eq!(gaps(&f, own_site, &times, now), before, "{context}");
                }
                let named = BTreeSet::from([sensor.to_string()]);
                assert_eq!(gap_sensors(&f, own_site, m(50), LOSS), named, "{context}");
                if sensor == B {
                    assert_eq!(gap_sensors(&f, &east, m(50), LOSS), named, "{context}");
                }
                assert_eq!(
                    status_gaps(&f, CUSTOMER, LOSS),
                    each_kind(sensor, since + 1, LOSS),
                    "{context}"
                );
                // No slot of it is counted as skipped.
                assert_none(&status(&f, CUSTOMER, LOSS).skipped_by_catchup);
                // Back, with its own gaps out of the way of the next sensor.
                give(&f, name, CUSTOMER, LOSS + 1);
                f.dai().delete_sensor_gap_rows(CUSTOMER).unwrap();
            }
        }
    }
}

#[test]
fn a_quiet_sensor_leaves_a_gap_only_where_it_decided() {
    let week_ago = LOSS - 7 * DAY;
    let times: Vec<i64> = (0..8 * 24)
        .map(|hour| LOSS - 8 * DAY + hour * HOUR)
        .collect();
    // A is alone at its site, or has one with a more recent record beside it, which
    // may be quiet itself.
    for other in [None, Some(LOSS), Some(LOSS - 3 * DAY)] {
        let (f, _, east) = three(true);
        give(&f, "b", OTHER, m(-500));
        give(&f, "c", OTHER, m(-500));
        collected(&f, A, week_ago, week_ago);
        if let Some(last) = other {
            give(&f, "b", CUSTOMER, m(-400));
            // As if it had always been there.
            let db = f.db();
            let history = db
                .cf_handle(super::super::super::super::SENSOR_CUSTOMERS)
                .unwrap();
            db.delete_cf(history, B).unwrap();
            collected(&f, B, last, last);
        }
        let before = gaps(&f, &east, &times, LOSS);
        give(&f, "a", OTHER, LOSS);
        assert_eq!(gaps(&f, &east, &times, LOSS), before, "{other:?}");
        let expected = if other.is_none() {
            each_kind(A, week_ago + 1, LOSS)
        } else {
            Vec::new()
        };
        assert_eq!(status_gaps(&f, CUSTOMER, LOSS), expected, "{other:?}");
    }
}

#[test]
fn a_quiet_sensor_in_two_sites_leaves_a_gap_at_the_one_it_decided() {
    // B is in the default site itself, where C has more recent records, and has a
    // channel in the second site, which it has for itself.
    let (f, default, east) = three(true);
    give(&f, "a", OTHER, m(-500));
    let week_ago = LOSS - 7 * DAY;
    collected(&f, B, week_ago, week_ago);
    collected(&f, C, LOSS, LOSS);
    let times = minutes_before(LOSS);
    for site in [&default, &east] {
        assert_eq!(
            gaps(&f, site, &times, LOSS),
            vec![site == &east; times.len()]
        );
    }
    give(&f, "b", OTHER, LOSS);
    for site in [&default, &east] {
        assert_eq!(
            gaps(&f, site, &times, LOSS),
            vec![site == &east; times.len()]
        );
    }
    assert_eq!(
        status_gaps(&f, CUSTOMER, LOSS),
        each_kind(B, week_ago + 1, LOSS)
    );
}

/// The sensor that stays had decided nothing for days when the other one, which
/// did, is lost.
#[test]
fn a_quiet_sensor_that_stays_does_not_take_the_place_of_the_lost_one() {
    let (f, _, east) = three(true);
    collected(&f, A, LOSS - 10 * MINUTE, LOSS);
    collected(&f, B, LOSS - 5 * DAY, LOSS - 5 * DAY);
    let times: Vec<i64> = (0..7 * 24)
        .map(|hour| LOSS - 7 * DAY + hour * HOUR)
        .chain(minutes_before(LOSS))
        .collect();
    let before = gaps(&f, &east, &times, LOSS);
    assert_eq!(
        before,
        times
            .iter()
            .map(|time| *time > LOSS - 10 * MINUTE)
            .collect::<Vec<_>>()
    );
    give(&f, "a", OTHER, LOSS);
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
    // It decides from then on, and again once it has a more recent record.
    assert_eq!(gaps(&f, &east, &[LOSS, LOSS + 1], NOW + HOUR), [true, true]);
    set_last_record(&f, B, LOSS + 1);
    assert_eq!(gaps(&f, &east, &[LOSS - DAY], NOW + HOUR), [true]);
}

/// A deterministic source of choices.
struct Choices(u64);

impl Choices {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % limit
    }

    fn of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }
}

/// Where a sensor of the customer is in a test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Place {
    Own,
    /// Its node was removed at the time.
    Removed(i64),
    Lost,
}

/// Whatever the sites, the channels and the states are, the answers for the time
/// before a sensor is removed or lost, or comes back, are the same right before and
/// right after it.
#[test]
fn a_loss_and_a_return_change_no_answer_for_the_time_before() {
    let sensors = [("a", A), ("b", B), ("c", C), ("e", "piglet.e.example")];
    for seed in 0..12 {
        let mut choices = Choices(seed);
        let f = setup();
        put(&f, "c", CUSTOMER, m(-600));
        put(&f, "e", CUSTOMER, m(-600));
        let mut sites = vec![f.store.ensure_default_site(CUSTOMER).unwrap()];
        for name in ["east", "west"] {
            let site = f.dai().create_site(CUSTOMER, name, &[], &[], &m(-600));
            sites.push(site.unwrap());
        }
        let mut changes = Vec::new();
        for step in 0..5 {
            let time = LOSS - 6 * DAY + step * DAY + 7 * MINUTE;
            changes.push(time);
            let (_, sensor) = choices.of(&sensors);
            let site = &sites[1 + choices.below(2)];
            let (listed, channels) = ([sensor.to_string()], [channel(sensor)]);
            let update = if choices.below(2) == 0 {
                DaiSiteUpdate {
                    sensors: Some(&listed),
                    ..DaiSiteUpdate::default()
                }
            } else {
                DaiSiteUpdate {
                    channels: Some(&channels),
                    ..DaiSiteUpdate::default()
                }
            };
            f.dai().update_site(CUSTOMER, site, &update, &time).unwrap();
        }
        // No two last records are the same time.
        let mut collect = |f: &Fixture, choices: &mut Choices, index: usize, now: i64, new| {
            // A negative one is that of a clock ahead.
            let ages = if new {
                [MINUTE, 2 * MINUTE, 3 * MINUTE, 4 * MINUTE, -3 * HOUR]
            } else {
                [10 * MINUTE, 3 * HOUR, 2 * DAY, 4 * DAY, -5 * DAY]
            };
            let last = now - choices.of(&ages) - i64::try_from(index).unwrap() * 1_000;
            let lag = choices.of(&[0, 17 * MINUTE, 26 * HOUR]);
            let cursor = if new { last } else { last.min(now) - lag };
            collected(f, sensors[index].1, cursor, last);
            changes.push(cursor);
            if !new && choices.below(2) == 0 {
                // The first one ends at the cursor.
                let start = cursor - choices.of(&[40 * MINUTE, HOUR, 30 * HOUR]);
                set_gap(
                    f,
                    sensors[index].1,
                    Kind::Kerberos,
                    start,
                    start + 40 * MINUTE,
                );
            }
            changes.clone()
        };
        let mut edges = Vec::new();
        for index in 0..sensors.len() {
            edges = collect(&f, &mut choices, index, LOSS, false);
        }

        let mut places = [Place::Own; 4];
        for step in 0..10 {
            let now = LOSS + step * 2 * HOUR;
            let index = choices.below(sensors.len());
            let mut times: Vec<i64> = (1..150).map(|n| now - n * 67 * MINUTE).collect();
            times.extend(edges.iter().flat_map(|edge| [edge - 1, *edge, edge + 1]));
            times.retain(|time| *time < now);
            let (name, place) = (sensors[index].0, places[index]);
            let next = match (place, choices.below(2)) {
                (Place::Own, 0) => Place::Removed(now),
                (Place::Own, _) | (Place::Removed(_), 0) => Place::Lost,
                (Place::Removed(_) | Place::Lost, _) => Place::Own,
            };
            if let (Place::Removed(removed), Place::Own) = (place, next) {
                // It counts for the time since its removal too once it is back.
                times.retain(|time| *time < removed);
            }
            let read = || -> Vec<_> {
                let answers = sites.iter().map(|site| gaps(&f, site, &times, now));
                answers.collect()
            };
            let before = read();
            match (place, next) {
                (_, Place::Removed(_)) => remove(&f, name, now),
                (Place::Removed(_), Place::Own) => put(&f, name, CUSTOMER, now),
                (Place::Removed(_), _) => put(&f, name, OTHER, now),
                (_, Place::Own) => give(&f, name, CUSTOMER, now),
                (_, Place::Lost) => give(&f, name, OTHER, now),
            }
            assert_eq!(
                read(),
                before,
                "seed {seed}, step {step}, {place:?} {next:?}"
            );
            places[index] = next;
            if next == Place::Own {
                // What it collects once it is back.
                edges = collect(&f, &mut choices, index, now + 90 * MINUTE, true);
            }
        }
    }
}

#[test]
fn nothing_after_the_loss_depends_on_the_sensor() {
    let times: Vec<i64> = (0..60).map(|n| LOSS + n * MINUTE).collect();
    let now = LOSS + 2 * HOUR;
    for with_another in [true, false] {
        let (f, _, east) = three(true);
        collected(&f, A, LOSS - HOUR, LOSS);
        collected(&f, C, now, now);
        give(&f, "a", OTHER, LOSS);
        if with_another {
            collected(&f, B, now, now);
        } else {
            give(&f, "b", OTHER, LOSS);
        }
        let targets = || {
            f.store
                .dai_active_query_targets(CUSTOMER, &east, now, 10)
                .unwrap()
        };
        query(&f, &east);
        set_activity(&f, &east, "10.0.0.1", LOSS + MINUTE, now);
        set_activity(&f, &east, "10.0.0.2", LOSS - 30 * MINUTE, now);
        let waiting = || {
            let sites = status(&f, CUSTOMER, now).sites;
            let site = sites.into_iter().find(|site| site.site == east).unwrap();
            site.active_query.waiting_ips
        };
        let check = |context: &str| {
            assert!(
                gaps(&f, &east, &times, now).iter().all(|is_gap| !is_gap),
                "{with_another}, {context}"
            );
            assert_eq!(targets().len(), 2, "{with_another}, {context}");
            assert_eq!(waiting(), 2, "{with_another}, {context}");
        };
        check("right after it");
        // The collection of the other customer stands still.
        collected(&f, A, BORDER, BORDER);
        check("standing still");
        set_earliest(&f, A, Kind::DhcpLease, LOSS);
        check("waiting");
        switch_other(
            &f,
            false,
            DaiSettings::default().enabled_observation_kinds(),
        );
        check("off");
    }
}

#[test]
fn a_sensor_that_returned_counts_from_then_on() {
    let back = LOSS + 3 * HOUR;
    let now = back + 2 * HOUR;
    // The other sensor of the site goes on, or fell quiet days before.
    for other in [now, LOSS - 3 * DAY] {
        let (f, _, east) = three(true);
        collected(&f, A, LOSS - 20 * MINUTE, LOSS);
        collected(&f, B, other, other);
        give(&f, "a", OTHER, LOSS);
        let before: Vec<i64> = (0..100).map(|n| LOSS - 1 - n * HOUR).collect();
        let between: Vec<i64> = (0..180).map(|n| LOSS + n * MINUTE).collect();
        let after: Vec<i64> = (0..100).map(|n| back + n * MINUTE).collect();
        let read = |times: &[i64]| gaps(&f, &east, times, now);
        let (old, gone) = (read(&before), read(&between));
        other_sends(&f, A, BORDER);

        give(&f, "a", CUSTOMER, back);
        for state in [back + 5 * MINUTE, back + HOUR, now] {
            collected(&f, A, state, now);
            assert_eq!(read(&before), old, "{other} {state}");
            assert_eq!(read(&between), gone, "{other} {state}");
            let expected: Vec<bool> = after.iter().map(|time| *time > state).collect();
            assert_eq!(read(&after), expected, "{other} {state}");
        }
        assert!(status_sensors(&f, CUSTOMER, now).contains(&A.to_string()));
        assert!(!status_sensors(&f, OTHER, now).contains(&A.to_string()));
        // What the other customer lost of it is that one's.
        assert_eq!(
            status_gaps(&f, OTHER, now),
            [(
                A.to_string(),
                Kind::DhcpLease,
                BORDER + 5 * MINUTE + 1,
                back
            )]
        );
    }
}

#[test]
fn a_sensor_given_on_and_back_leaves_each_customer_its_own_gap() {
    let (f, _, _) = three(true);
    let third = 3;
    collected(&f, C, LOSS - 10 * MINUTE, LOSS);
    give(&f, "c", OTHER, LOSS);
    // Two moves within one slot: nothing was collected in between.
    give(&f, "c", third, LOSS + MINUTE);
    assert_none(&status_gaps(&f, OTHER, m(120)));
    // The third customer has device identification off.
    collected(&f, C, m(70), m(80));
    give(&f, "c", OTHER, m(90));
    assert_none(&gap_rows(&f, third).concat());
    collected(&f, C, m(100), m(110));
    give(&f, "c", CUSTOMER, m(120));
    collected(&f, C, m(130), m(140));
    remove(&f, "c", m(150));
    put(&f, "c", OTHER, m(160));
    assert_eq!(
        status_gaps(&f, OTHER, m(170)),
        each_kind(C, m(100) + 1, m(120))
    );
    let mut own = each_kind(C, LOSS - 10 * MINUTE + 1, LOSS);
    // No site lists it, so it counts until its node was removed.
    own.extend(each_kind(C, m(130) + 1, m(150)));
    own.sort_unstable_by_key(|(_, kind, start, _)| {
        (super::super::super::kind_number(*kind), *start)
    });
    assert_eq!(status_gaps(&f, CUSTOMER, m(170)), own);
}

#[test]
fn a_removal_alone_changes_nothing_and_a_later_move_reaches_back_no_further() {
    for listed in [true, false] {
        let (f, default, east) = three(true);
        let (name, sensor, site) = if listed {
            ("a", A, &east)
        } else {
            ("c", C, &default)
        };
        give(&f, "b", OTHER, m(-500));
        collected(&f, sensor, LOSS, LOSS);
        give(&f, name, OTHER, LOSS);
        // Back, so its last part of the history begins here.
        let back = LOSS + HOUR;
        give(&f, name, CUSTOMER, back);
        collected(&f, sensor, back - HOUR, back + HOUR);
        set_gap(&f, sensor, Kind::Kerberos, back + MINUTE, back + 2 * MINUTE);
        let now = back + 2 * HOUR;
        let with_node = status(&f, CUSTOMER, now);
        let times: Vec<i64> = (-90..100).map(|n| back + n * MINUTE).collect();
        let is_gap = gaps(&f, site, &times, now);
        assert_eq!(
            is_gap,
            times.iter().map(|time| *time >= back).collect::<Vec<_>>()
        );

        // It is read as long as a site lists it. If none does, it is no sensor of
        // the present, and the answers for the time before stay.
        remove(&f, name, now);
        assert_eq!(gaps(&f, site, &times, now), is_gap);
        if listed {
            assert_eq!(status(&f, CUSTOMER, now), with_node);
        } else {
            assert!(!status_sensors(&f, CUSTOMER, now).contains(&sensor.to_string()));
            assert_none(&status_gaps(&f, CUSTOMER, now));
        }

        for moved in [now, back + 7 * DAY] {
            // Once at the same time, and once a week later.
            if moved > now {
                give(&f, name, CUSTOMER, now + 1);
                collected(&f, sensor, now + 1, now + 1);
                remove(&f, name, now + 2);
            }
            let before = status_gaps(&f, CUSTOMER, now);
            put(&f, name, OTHER, moved);
            let added: Vec<_> = status_gaps(&f, CUSTOMER, moved)
                .into_iter()
                .filter(|gap| !before.contains(gap))
                .collect();
            // Without a site that lists it, it counts until its node was removed.
            let expected = match (moved == now, listed) {
                (true, _) => each_kind(sensor, back, now),
                (false, true) => each_kind(sensor, now + 2, moved),
                (false, false) => Vec::new(),
            };
            assert_eq!(added, expected, "{listed} {moved}");
            assert_eq!(gaps(&f, site, &times, now), is_gap, "{listed} {moved}");
        }
    }
}

/// A sensor of the default site is known by its node alone, and by the history once
/// that is removed.
#[test]
fn a_move_after_a_removal_changes_no_answer_of_an_unlisted_sensor() {
    let since = LOSS - 20 * MINUTE;
    for (moved, other_on) in [
        (LOSS, true),
        (LOSS + HOUR, false),
        (LOSS + HOUR, true),
        (LOSS + 7 * DAY, true),
    ] {
        let (f, default, east) = three(other_on);
        give(&f, "b", OTHER, m(-500));
        collected(&f, A, LOSS, LOSS);
        collected(&f, C, since, LOSS);
        set_gap(&f, C, Kind::Kerberos, m(0), m(5));
        let all = |end| {
            let hours = (1..48).map(|n| end - n * HOUR);
            minutes_before(LOSS + 5 * MINUTE)
                .into_iter()
                .chain(hours)
                .filter(move |time| *time < end)
                .collect::<Vec<_>>()
        };
        let read = |end, now| [&default, &east].map(|site| gaps(&f, site, &all(end), now));
        let before = read(LOSS, LOSS);
        for (index, time) in all(LOSS).iter().enumerate() {
            let is_gap = (m(0)..m(5)).contains(time) || *time > since;
            assert_eq!(before[0][index], is_gap, "{time}");
        }
        remove(&f, "c", LOSS);
        assert_eq!(read(LOSS, LOSS), before, "{moved}");

        // Nothing depends on it from its removal on.
        let after: Vec<i64> = (0..60).map(|n| LOSS + n * MINUTE).collect();
        assert!(!gaps(&f, &default, &after, moved).contains(&true));
        assert!(!status_sensors(&f, CUSTOMER, moved).contains(&C.to_string()));

        let right_before = read(moved, moved);
        assert!(right_before[0].contains(&true));
        put(&f, "c", OTHER, moved);
        assert_eq!(read(moved, moved), right_before, "{moved}");
        assert!(!gaps(&f, &default, &after, moved).contains(&true));
        let named = BTreeSet::from([C.to_string()]);
        for time in [m(2), since + 1, LOSS - 1] {
            assert_eq!(gap_sensors(&f, &default, time, moved), named, "{moved}");
        }
        let mut own = each_kind(C, since + 1, LOSS);
        own.insert(1, (C.to_string(), Kind::Kerberos, m(0), m(5)));
        assert_eq!(status_gaps(&f, CUSTOMER, moved), own, "{moved}");
        assert_none(&status_gaps(&f, OTHER, moved));
    }
}

/// The removal is the end of what a sensor counts for also if a site listed it until
/// later, and if its host got another name.
#[test]
fn a_sensor_that_is_listed_no_more_counts_until_its_node_was_removed() {
    for renamed in [false, true] {
        let (f, _, east) = three(true);
        give(&f, "b", OTHER, m(-500));
        collected(&f, A, m(40), LOSS);
        let times = minutes_before(LOSS);
        let before = gaps(&f, &east, &times, LOSS);
        assert!(before.contains(&true));
        if renamed {
            edit(&f, "a", LOSS, |profile| {
                profile.hostname = "new.example".to_string();
            });
        } else {
            remove(&f, "a", LOSS);
        }
        let update = DaiSiteUpdate {
            sensors: Some(&[]),
            ..DaiSiteUpdate::default()
        };
        let unlisted = LOSS + HOUR;
        f.dai()
            .update_site(CUSTOMER, &east, &update, &unlisted)
            .unwrap();
        let now = unlisted + HOUR;
        let read = || {
            (
                gaps(&f, &east, &times, now),
                gaps(&f, &east, &[LOSS, LOSS + MINUTE, unlisted], now),
            )
        };
        let expected = (before, vec![false; 3]);
        assert_eq!(read(), expected, "{renamed}");
        put(&f, "n", OTHER, now);
        edit(&f, "n", now, |profile| {
            profile.hostname = "a.example".to_string();
        });
        assert_eq!(read(), expected, "{renamed}");
        assert_eq!(
            status_gaps(&f, CUSTOMER, now),
            each_kind(A, m(40) + 1, LOSS)
        );
    }
}

/// What a sensor had not delivered before its removal is never delivered, so no
/// address waits for it.
#[test]
fn a_removed_sensor_that_no_site_lists_holds_back_no_active_query() {
    let (f, default, _) = three(true);
    give(&f, "b", OTHER, m(-500));
    query(&f, &default);
    collected(&f, C, LOSS - HOUR, LOSS);
    let now = LOSS + HOUR;
    set_activity(&f, &default, "10.0.0.1", LOSS - 30 * MINUTE, now);
    let read = || {
        let targets = f
            .store
            .dai_active_query_targets(CUSTOMER, &default, now, 10)
            .unwrap();
        let sites = status(&f, CUSTOMER, now).sites;
        let site = sites.into_iter().find(|site| site.site == default).unwrap();
        (targets.len(), site.active_query.waiting_ips)
    };
    assert_eq!(read(), (0, 0));
    remove(&f, "c", LOSS);
    assert_eq!(read(), (1, 1));
    assert_eq!(
        gaps(&f, &default, &[LOSS - MINUTE, LOSS], now),
        [true, false]
    );
    put(&f, "c", OTHER, now);
    assert_eq!(read(), (1, 1));
}

/// A sensor that was a storage sensor when its node was removed counts for no time,
/// before a move and after it.
#[test]
fn a_removed_storage_sensor_makes_no_gap() {
    let (f, default, _) = three(true);
    give(&f, "b", OTHER, m(-500));
    collected(&f, C, m(40), LOSS);
    set_gap(&f, C, Kind::Kerberos, m(0), m(5));
    let times = minutes_before(LOSS);
    assert!(gaps(&f, &default, &times, LOSS).contains(&true));
    super::storage_tests::set_agents(&f, "c", &[super::storage_tests::STORAGE]);
    let is_complete = || !gaps(&f, &default, &times, LOSS).contains(&true);
    assert!(is_complete());
    remove(&f, "c", LOSS);
    assert!(is_complete());
    put(&f, "c", OTHER, LOSS);
    assert!(is_complete());
    assert_none(&gap_rows(&f, CUSTOMER).concat());
}

#[test]
fn a_sensor_known_by_a_channel_leaves_no_gap_after_the_channel_left() {
    let (f, default, east) = three(true);
    collected(&f, B, m(10), m(60));
    set_gap(&f, B, Kind::Kerberos, m(0), m(5));
    remove(&f, "b", m(20));
    let update = DaiSiteUpdate {
        channels: Some(&[]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, &east, &update, &m(38))
        .unwrap();
    collected(&f, A, LOSS, LOSS);
    collected(&f, C, LOSS, LOSS);
    let times = minutes_before(LOSS);
    let read = || [&default, &east].map(|site| gaps(&f, site, &times, LOSS));
    let before = read();
    assert!(before.iter().all(|site| site.contains(&true)));
    put(&f, "b", OTHER, LOSS);
    assert_eq!(read(), before);
    let ends: BTreeSet<i64> = status_gaps(&f, CUSTOMER, LOSS)
        .into_iter()
        .map(|(_, _, _, end)| end)
        .collect();
    // The channel left at the next boundary.
    assert_eq!(ends, BTreeSet::from([m(5), m(40)]));
}

#[test]
fn the_gaps_of_a_kind_are_joined_and_end_with_the_loss() {
    for (cursor, stored, expected) in [
        // Apart, overlapping, touching, apart by the compared time alone, spanning the
        // loss, and ending exactly there.
        (
            m(40),
            vec![(m(0), m(5))],
            vec![(m(0), m(5)), (m(40) + 1, LOSS)],
        ),
        (m(40), vec![(m(0), m(41))], vec![(m(0), LOSS)]),
        (m(40), vec![(m(0), m(40) + 1)], vec![(m(0), LOSS)]),
        (
            m(40),
            vec![(m(0), m(40))],
            vec![(m(0), m(40)), (m(40) + 1, LOSS)],
        ),
        (m(40), vec![(m(50), LOSS + HOUR)], vec![(m(40) + 1, LOSS)]),
        (m(40), vec![(m(50), LOSS)], vec![(m(40) + 1, LOSS)]),
        // Nothing is missing.
        (LOSS, vec![(m(50), LOSS)], vec![(m(50), LOSS)]),
        (LOSS, vec![(m(50), LOSS + HOUR)], vec![(m(50), LOSS)]),
        (LOSS, vec![(LOSS, LOSS + HOUR)], vec![]),
        (LOSS, vec![(m(0), m(5)), (m(5), m(9))], vec![(m(0), m(9))]),
    ] {
        let (f, _, east) = three(true);
        collected(&f, A, cursor, LOSS);
        collected(&f, B, LOSS, LOSS);
        for (start, end) in &stored {
            set_gap(&f, A, Kind::Kerberos, *start, *end);
        }
        let times = minutes_before(LOSS);
        let before = gaps(&f, &east, &times, LOSS);
        give(&f, "a", OTHER, LOSS);
        assert_eq!(gaps(&f, &east, &times, LOSS), before, "{cursor} {stored:?}");
        let kerberos: Vec<_> = status_gaps(&f, CUSTOMER, LOSS)
            .into_iter()
            .filter(|(_, kind, ..)| *kind == Kind::Kerberos)
            .map(|(_, _, start, end)| (start, end))
            .collect();
        assert_eq!(kerberos, expected, "{cursor} {stored:?}");
    }
}

#[test]
fn only_the_gap_kinds_of_the_earlier_customer_count() {
    let (f, _, _) = three(true);
    // CUSTOMER has ARP off and a DHCP that never finished a send, OTHER has RADIUS
    // off.
    let mut kinds = DaiSettings::default().enabled_observation_kinds();
    f.update_settings(|update| {
        update
            .observation_kinds
            .retain(|kind| *kind != Kind::ArpPair);
    });
    kinds.retain(|kind| *kind != Kind::RadiusSession);
    switch_other(&f, true, kinds);
    collected(&f, A, m(50), LOSS);
    set_cursor(&f, A, Kind::DhcpLease, m(10), false);
    set_cursor(&f, A, Kind::ArpPair, m(20), true);
    set_cursor(&f, A, Kind::DnsName, m(30), true);
    set_cursor(&f, A, Kind::RadiusSession, m(40), true);
    give(&f, "a", OTHER, LOSS);
    let lost: Vec<_> = [Kind::Kerberos, Kind::RadiusSession]
        .into_iter()
        .map(|kind| (A.to_string(), kind, m(40) + 1, LOSS))
        .collect();
    assert_eq!(status_gaps(&f, CUSTOMER, LOSS), lost);

    // With device identification off none is written, and the stored ones stay.
    collected(&f, C, m(50), LOSS);
    set_gap(&f, C, Kind::Kerberos, m(0), m(5));
    switch(&f, false);
    give(&f, "c", OTHER, LOSS);
    switch(&f, true);
    let mut expected = lost;
    expected.push((C.to_string(), Kind::Kerberos, m(0), m(5)));
    assert_eq!(status_gaps(&f, CUSTOMER, LOSS), expected);
}

/// One write that changes the hostname and the customer closes the old name.
#[test]
fn a_name_that_is_closed_leaves_its_gap_too() {
    let (f, _, east) = three(true);
    collected(&f, A, m(40), LOSS);
    let times = minutes_before(LOSS);
    let before = gaps(&f, &east, &times, LOSS);
    edit(&f, "a", LOSS, |profile| {
        profile.customer_id = OTHER;
        profile.hostname = "new.example".to_string();
    });
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
    assert_eq!(
        status_gaps(&f, CUSTOMER, LOSS),
        each_kind(A, m(40) + 1, LOSS)
    );
    assert!(!status_sensors(&f, CUSTOMER, LOSS).contains(&A.to_string()));
    assert_none(&gap_rows(&f, OTHER).concat());
}

/// The name a node gets can be one that another customer had.
#[test]
fn a_name_taken_over_by_a_rename_leaves_a_gap_of_the_one_that_had_it() {
    let (f, _, east) = three(true);
    collected(&f, A, m(40), LOSS);
    let times = minutes_before(LOSS);
    let before = gaps(&f, &east, &times, LOSS);
    remove(&f, "a", m(61));
    edit(&f, "d", LOSS, |profile| {
        profile.hostname = "a.example".to_string();
    });
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
    assert_eq!(
        status_gaps(&f, CUSTOMER, LOSS),
        each_kind(A, m(40) + 1, LOSS)
    );
    assert!(status_sensors(&f, OTHER, LOSS).contains(&A.to_string()));
}

/// A node without a sensor agent registers no name, but a name that it takes over
/// is closed if the history of its old one gives the time to another customer.
#[test]
fn a_name_closed_by_the_rename_of_a_node_without_an_agent_leaves_its_gap() {
    let (f, _, east) = three(true);
    collected(&f, A, m(40), LOSS);
    collected(&f, B, LOSS, LOSS);
    let times = minutes_before(LOSS);
    let before = gaps(&f, &east, &times, LOSS);
    assert!(before.contains(&true));
    remove(&f, "a", m(61));
    super::storage_tests::set_agents(&f, "d", &[]);
    edit(&f, "d", LOSS, |profile| {
        profile.hostname = "a.example".to_string();
    });
    assert!(!status_sensors(&f, CUSTOMER, LOSS).contains(&A.to_string()));
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
    let own = each_kind(A, m(40) + 1, LOSS);
    assert_eq!(status_gaps(&f, CUSTOMER, LOSS), own);
    // It adds nothing that the node gives the name later.
    super::storage_tests::set_agents(&f, "d", &[super::storage_tests::INTEGRATED]);
    assert_eq!(status_gaps(&f, CUSTOMER, LOSS), own);
    assert_none(&gap_rows(&f, OTHER).concat());
}

/// A last record after the time of the loss, by a clock ahead, makes a sensor quiet
/// as an old one does.
#[test]
fn a_sensor_with_a_clock_ahead_leaves_a_gap_only_if_it_decided() {
    for with_another in [true, false] {
        let (f, _, east) = three(true);
        collected(&f, A, m(40), LOSS + HOUR);
        if with_another {
            collected(&f, B, LOSS, LOSS);
        } else {
            give(&f, "b", OTHER, m(-500));
        }
        let times = minutes_before(LOSS);
        let before = gaps(&f, &east, &times, LOSS);
        assert_eq!(before.contains(&true), !with_another);
        give(&f, "a", OTHER, LOSS);
        assert_eq!(gaps(&f, &east, &times, LOSS), before, "{with_another}");
    }
}

/// The sensor with the clock ahead is the one that stays, and then is lost as well.
#[test]
fn a_sensor_with_a_clock_ahead_does_not_take_the_place_of_a_recent_one() {
    let (f, _, east) = three(true);
    let since = LOSS - 10 * MINUTE;
    collected(&f, A, since, LOSS);
    collected(&f, B, LOSS - 7 * DAY, LOSS + 3 * DAY);
    let times: Vec<i64> = (0..8 * 24)
        .map(|hour| LOSS - 8 * DAY + hour * HOUR)
        .chain(minutes_before(LOSS))
        .collect();
    let before = gaps(&f, &east, &times, LOSS);
    assert_eq!(
        before,
        times.iter().map(|time| *time > since).collect::<Vec<_>>()
    );
    give(&f, "a", OTHER, LOSS);
    // Also once the last record of the lost sensor is more than 24 hours old.
    for now in [LOSS, LOSS + 2 * DAY] {
        assert_eq!(gaps(&f, &east, &times, now), before, "{now}");
    }
    // It decides for the time since.
    assert_eq!(gaps(&f, &east, &[LOSS], LOSS + HOUR), [true]);
    give(&f, "b", OTHER, LOSS + HOUR);
    assert_eq!(gaps(&f, &east, &times, LOSS + HOUR), before);
    assert_eq!(gaps(&f, &east, &[LOSS], LOSS + HOUR), [true]);
}

/// A sensor known only by a channel that left is lost with a last record after the
/// time the channel left, which was recent all the same.
#[test]
fn a_recent_sensor_whose_channel_left_before_the_loss_keeps_its_place() {
    let (f, _, east) = three(true);
    give(&f, "c", OTHER, m(-500));
    remove(&f, "b", m(20));
    let update = DaiSiteUpdate {
        channels: Some(&[]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, &east, &update, &m(38))
        .unwrap();
    collected(&f, B, m(30), LOSS);
    collected(&f, A, LOSS - 7 * DAY, LOSS + HOUR);
    let times = minutes_before(LOSS);
    let before = gaps(&f, &east, &times, LOSS);
    assert!(before.contains(&false));
    put(&f, "b", OTHER, LOSS);
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
}

#[test]
fn a_storage_sensor_leaves_no_gap() {
    let (f, _, east) = three(true);
    collected(&f, A, m(40), LOSS);
    collected(&f, B, LOSS, LOSS);
    set_gap(&f, A, Kind::Kerberos, m(0), m(5));
    super::storage_tests::set_agents(&f, "a", &[super::storage_tests::STORAGE]);
    let times = minutes_before(LOSS);
    let before = gaps(&f, &east, &times, LOSS);
    assert!(!before.contains(&true));
    give(&f, "a", OTHER, LOSS);
    assert_eq!(gaps(&f, &east, &times, LOSS), before);
    assert_none(&status_gaps(&f, CUSTOMER, LOSS));
}

#[test]
fn an_item_that_names_a_lost_sensor_is_resolved_at_the_same_site() {
    let (f, _, _) = three(true);
    for (_, sensor) in THREE {
        collected(&f, sensor, NOW + HOUR, NOW + HOUR);
    }
    let read = || {
        THREE.map(|(_, sensor)| {
            let item = at(None, "10.0.0.1", m(30));
            [
                outcome(&f, with_sensors(item.clone(), &[sensor])),
                outcome(&f, with_channels(item, &[channel(sensor)])),
            ]
            .map(|found| found.map(|answer| (answer.site, answer.subject, answer.multi_site)))
        })
    };
    let before = read();
    for (name, _) in THREE {
        give(&f, name, OTHER, LOSS);
    }
    assert_eq!(read(), before);
}

#[test]
fn deleting_a_customer_removes_its_gaps_only() {
    for deleted in [CUSTOMER, OTHER] {
        let (f, _, _) = three(true);
        for (_, sensor) in THREE {
            collected(&f, sensor, m(40), LOSS);
        }
        give(&f, "a", OTHER, LOSS);
        give(&f, "c", OTHER, LOSS);
        collected(&f, A, m(70), m(80));
        collected(&f, C, m(70), m(80));
        set_gap(&f, B, Kind::Kerberos, m(0), m(5));
        give(&f, "c", CUSTOMER, m(90));
        collected(&f, C, m(95), m(95));
        let kept = CUSTOMER + OTHER - deleted;
        for customer in [CUSTOMER, OTHER] {
            for rows in gap_rows(&f, customer) {
                assert_ne!(rows.len(), 0, "{customer}");
            }
        }
        let before = gap_rows(&f, kept);
        let shown = status_gaps(&f, kept, m(100));
        f.store.delete_dai_customer(deleted, &[]).unwrap();
        assert_none(&gap_rows(&f, deleted).concat());
        assert_eq!(gap_rows(&f, kept), before);
        assert_eq!(status_gaps(&f, kept, m(100)), shown);
    }
}

/// B's node is gone too, so only the history tells whose the sensor is.
#[test]
fn deleting_a_customer_leaves_the_state_of_a_sensor_it_only_lists() {
    let (f, _, _) = three(true);
    f.store
        .dai_cursors(&[A.to_string(), B.to_string()], m(0))
        .unwrap();
    f.lease(A, &Lease::ack(m(30), "10.0.0.1", 1));
    f.lease(B, &Lease::ack(m(30), "10.0.0.2", 2));
    for (name, sensor) in [("a", A), ("b", B)] {
        give(&f, name, OTHER, LOSS);
        other_sends(&f, sensor, BORDER);
        f.lease(sensor, &Lease::ack(BORDER, "10.0.0.3", 3));
    }
    remove(&f, "a", m(80));
    remove(&f, "b", m(80));
    let pending = |customer| {
        let mut rows = f.rows(super::super::super::super::DAI_PENDING);
        rows.retain(|(_, value)| {
            let row: SeenRow = super::super::super::super::deserialize(value).unwrap();
            row.customer_id == customer
        });
        rows
    };
    let state = || {
        [
            super::super::super::super::DAI_CURSORS,
            super::super::super::super::DAI_SENSOR_STATE,
            super::super::super::super::DAI_SENSOR_KIND_RECEIPTS,
        ]
        .map(|family| {
            let mut rows = f.rows(family);
            rows.retain(|(key, _)| [A, B].iter().any(|name| key.starts_with(&sensor_key(name))));
            rows
        })
    };
    assert_eq!(pending(CUSTOMER).len(), 2);
    let kept = (state(), pending(OTHER));
    assert_eq!(kept.1.len(), 2);

    // Also if the caller names it.
    f.store
        .delete_dai_customer(CUSTOMER, &[A.to_string()])
        .unwrap();
    assert_eq!((state(), pending(OTHER)), kept);
    assert_none(&pending(CUSTOMER));
}

#[test]
fn a_customer_that_was_forgotten_keeps_its_sensors() {
    let (f, _, east) = three(true);
    collected(&f, A, m(40), LOSS);
    set_gap(&f, A, Kind::Kerberos, m(0), m(5));
    let read = || {
        (
            gaps(&f, &east, &minutes_before(LOSS), LOSS),
            status(&f, CUSTOMER, LOSS),
        )
    };
    let before = read();
    // Its nodes still give the names, whose entries are closed.
    f.store
        .sensor_customers_map()
        .forget_customer(CUSTOMER)
        .unwrap();
    assert_eq!(read(), before);
    give(&f, "a", OTHER, LOSS);
    assert_eq!(gaps(&f, &east, &minutes_before(LOSS), LOSS), before.0);
}
