//! Tests of a sensor that a customer lost, for each combination of the settings of
//! the two customers and for each way a sensor is known.

use super::*;

/// A gap kind that only [`CUSTOMER`] has on with [`Settings::Unequal`].
const ONLY_OWN: Kind = Kind::ArpPair;
/// A gap kind that only [`OTHER`] has on with [`Settings::Unequal`].
const ONLY_OTHER: Kind = Kind::RadiusSession;

/// The settings of [`CUSTOMER`], the earlier customer, and of [`OTHER`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Settings {
    /// Both have device identification on, with the same kinds.
    Same,
    /// Both have it on, each with a gap kind the other has off.
    Unequal,
    /// Only the earlier customer has it on.
    OnlyEarlier,
    /// Only the later customer has it on when the sensor changes hands. The earlier
    /// one has it on before, so that there is something to lose.
    OnlyLater,
}

impl Settings {
    const ALL: [Self; 4] = [
        Self::Same,
        Self::Unequal,
        Self::OnlyEarlier,
        Self::OnlyLater,
    ];

    /// Returns the store of [`three`] with these settings, and its sites.
    fn three(self) -> (Fixture, String, String) {
        let (f, default, east) = three(self.is_other_on());
        if self == Self::Unequal {
            kinds_off(&f, &[ONLY_OTHER]);
            let mut kinds = DaiSettings::default().enabled_observation_kinds();
            kinds.retain(|kind| *kind != ONLY_OWN);
            switch_other(&f, true, kinds);
        }
        (f, default, east)
    }

    fn is_other_on(self) -> bool {
        self != Self::OnlyEarlier
    }

    /// Returns whether the earlier customer has device identification on when it
    /// loses a sensor.
    fn is_on_at_loss(self) -> bool {
        self != Self::OnlyLater
    }

    /// Returns the gap kinds [`collect`](Self::collect) collects that count for the
    /// earlier customer, in the order of their numbers.
    fn own_kinds(self) -> Vec<Kind> {
        let mut kinds = EVIDENCE.to_vec();
        if self == Self::Unequal {
            kinds.push(ONLY_OWN);
        }
        kinds
    }

    /// Gives `sensor` the cursor `cursor` of each kind that counts for the earlier
    /// customer, and the last received record time `last`. With unequal kinds, the
    /// one only the other customer has on lags far behind, which holds nothing back.
    fn collect(self, f: &Fixture, sensor: &str, cursor: i64, last: i64) {
        collected(f, sensor, cursor, last);
        if self == Self::Unequal {
            set_cursor(f, sensor, ONLY_OWN, cursor, true);
            set_cursor(f, sensor, ONLY_OTHER, cursor - 5 * HOUR, true);
        }
    }

    /// Returns the gap `[start, end)` of `sensor` of each of the own kinds.
    fn each_own(self, sensor: &str, start: i64, end: i64) -> Vec<(String, Kind, i64, i64)> {
        self.own_kinds()
            .into_iter()
            .map(|kind| (sensor.to_string(), kind, start, end))
            .collect()
    }

    /// Turns the earlier customer off if it is off at the loss.
    fn before_loss(self, f: &Fixture) {
        if !self.is_on_at_loss() {
            switch(f, false);
        }
    }

    /// Turns the earlier customer on again if it was off at the loss, where the
    /// sensors `stay`, which it still has, have the cursor and the last received
    /// record time each is given with.
    fn after_loss(self, f: &Fixture, stay: &[(&str, i64)]) {
        if !self.is_on_at_loss() {
            switch(f, true);
            for (sensor, time) in stay {
                self.collect(f, sensor, *time, *time);
            }
        }
    }
}

/// Stores a gap of `customer`.
fn set_gap_of(f: &Fixture, customer: u32, sensor: &str, kind: Kind, start: i64, end: i64) {
    f.put(
        super::super::super::super::super::DAI_SENSOR_GAPS,
        &gap_key(customer, sensor, kind, start),
        &GapRow::everywhere(end),
    );
}

/// Asserts that the answers at `site` at each of `times` are no evidence gaps.
fn assert_complete(f: &Fixture, site: &str, times: &[i64], now: i64, context: &str) {
    let wrong: Vec<i64> = times
        .iter()
        .zip(gaps(f, site, times, now))
        .filter_map(|(time, is_gap)| is_gap.then_some(*time))
        .collect();
    assert!(wrong.is_empty(), "{context}: {wrong:?}");
}

/// Returns the names of the sensors in `site` of [`three`], `sensor` left out.
fn beside(sensor: &str, is_east: bool) -> Vec<(&'static str, &'static str)> {
    // A is listed by the second site and B has a channel there. B and C are in the
    // default site.
    let all = if is_east {
        [("a", A), ("b", B)]
    } else {
        [("b", B), ("c", C)]
    };
    all.into_iter()
        .filter(|(_, other)| *other != sensor)
        .collect()
}

/// Each way a sensor is known with a site it belongs to: listed by the second site,
/// by a channel there, and in the default site, which lists none.
const PLACES: [(&str, &str, bool); 4] = [
    ("a", A, true),
    ("b", B, true),
    ("b", B, false),
    ("c", C, false),
];

#[test]
fn each_customer_has_its_own_state_and_gaps_after_the_loss() {
    for settings in Settings::ALL {
        let context = format!("{settings:?}");
        let (f, default, east) = settings.three();
        for (_, sensor) in THREE {
            settings.collect(&f, sensor, LOSS, LOSS);
            set_gap(&f, sensor, Kind::DhcpLease, m(-30), m(-20));
            if settings == Settings::Unequal {
                set_gap(&f, sensor, ONLY_OWN, m(-50), m(-40));
            }
        }
        let own = status_gaps(&f, CUSTOMER, LOSS);
        settings.before_loss(&f);
        for (name, _) in THREE {
            give(&f, name, OTHER, LOSS);
        }

        let now = m(90);
        let times = minutes_before(now);
        let read = || {
            (
                status(&f, CUSTOMER, now),
                [&default, &east].map(|site| gaps(&f, site, &times, now)),
            )
        };
        assert_eq!(status_gaps(&f, CUSTOMER, now), own, "{context}");
        assert_none(&status_sensors(&f, CUSTOMER, now));
        assert_none(&status_gaps(&f, OTHER, now));
        for sensor in status(&f, OTHER, now).sensors {
            assert_eq!(sensor.last_record_time, None, "{context}");
            assert!(sensor.cursors.iter().all(|c| c.cursor >= BORDER));
        }

        let before = read();
        if settings.is_other_on() {
            let mut kinds = vec![Kind::Kerberos];
            if settings == Settings::Unequal {
                kinds.push(ONLY_OTHER);
            }
            for (_, sensor) in THREE {
                other_sends(&f, sensor, BORDER);
                // Each skips time, so it writes a gap of the other customer.
                for kind in &kinds {
                    send(&f, sensor, *kind, m(80), m(80), Some(m(75)), m(86));
                }
            }
            assert_eq!(status_gaps(&f, OTHER, now).len(), 3 * kinds.len());
            assert_eq!(read(), before, "{context}");
        }

        settings.after_loss(&f, &[]);
        assert_eq!(status_gaps(&f, CUSTOMER, now), own, "{context}");
        for site in [&default, &east] {
            let expected: Vec<bool> = times
                .iter()
                .map(|time| {
                    (m(-30)..m(-20)).contains(time)
                        || (settings == Settings::Unequal && (m(-50)..m(-40)).contains(time))
                })
                .collect();
            assert_eq!(gaps(&f, site, &times, now), expected, "{context}");
        }
        if settings == Settings::Unequal {
            // A gap of a kind that is off now is still told of, but decides nothing.
            kinds_off(&f, &[ONLY_OWN, ONLY_OTHER]);
            assert_eq!(status_gaps(&f, CUSTOMER, now), own);
            assert_eq!(
                gaps(&f, &east, &[m(-45), m(-25)], now),
                [false, true],
                "{context}"
            );
        }
    }
}

/// What holds a sensor back.
#[derive(Clone, Copy, Debug)]
enum Behind {
    Cursors,
    /// The cursor of the kind that only the earlier customer has on.
    OwnKind,
    Pending,
    LastRecord,
}

#[test]
fn what_was_not_delivered_is_kept_by_the_settings_at_the_loss() {
    let since = LOSS - 22 * MINUTE;
    for settings in [Settings::Unequal, Settings::OnlyLater] {
        for behind in [
            Behind::Cursors,
            Behind::OwnKind,
            Behind::Pending,
            Behind::LastRecord,
        ] {
            if matches!(behind, Behind::OwnKind) && settings != Settings::Unequal {
                continue;
            }
            for (name, sensor, is_east) in PLACES {
                let context = format!("{settings:?} {behind:?} {sensor} {is_east}");
                let (f, default, east) = settings.three();
                let site = if is_east { &east } else { &default };
                for (_, other) in THREE {
                    settings.collect(&f, other, LOSS, LOSS);
                }
                match behind {
                    Behind::Cursors => settings.collect(&f, sensor, since, LOSS),
                    Behind::OwnKind => set_cursor(&f, sensor, ONLY_OWN, since, true),
                    Behind::Pending => set_earliest(&f, sensor, Kind::Kerberos, since),
                    Behind::LastRecord => settings.collect(&f, sensor, LOSS, since),
                }
                let times = minutes_before(LOSS);
                let before = gaps(&f, site, &times, LOSS);
                let expected: Vec<bool> = times.iter().map(|time| *time > since).collect();
                assert_eq!(before, expected, "{context}");

                settings.before_loss(&f);
                give(&f, name, OTHER, LOSS);
                if settings.is_on_at_loss() {
                    for now in [LOSS, NOW + DAY] {
                        assert_eq!(gaps(&f, site, &times, now), before, "{context}");
                    }
                    let named = BTreeSet::from([sensor.to_string()]);
                    assert_eq!(gap_sensors(&f, site, m(50), LOSS), named, "{context}");
                    let kept = settings.each_own(sensor, since + 1, LOSS);
                    assert_eq!(status_gaps(&f, CUSTOMER, LOSS), kept, "{context}");
                } else {
                    // Nothing is kept, and nothing was an evidence gap meanwhile.
                    assert_complete(&f, site, &times, LOSS, &context);
                    let stay = THREE.map(|(_, other)| (other, LOSS));
                    let stay: Vec<_> = stay.into_iter().filter(|(s, _)| *s != sensor).collect();
                    settings.after_loss(&f, &stay);
                    assert_none(&gap_rows(&f, CUSTOMER).concat());
                    assert_complete(&f, site, &times, LOSS, &context);
                }
            }
        }
    }
}

#[test]
fn a_quiet_sensor_keeps_its_place_by_the_settings_at_the_loss() {
    let week_ago = LOSS - 7 * DAY;
    let times: Vec<i64> = (0..8 * 24)
        .map(|hour| LOSS - 8 * DAY + hour * HOUR)
        .chain(minutes_before(LOSS))
        .collect();
    let since = |start: i64| -> Vec<bool> { times.iter().map(|time| *time > start).collect() };
    for settings in [
        Settings::Unequal,
        Settings::OnlyEarlier,
        Settings::OnlyLater,
    ] {
        // The states of A and B, what is an evidence gap in the second site and in
        // the default one, and the lost sensor with what it leaves. C is recent.
        let cases = [
            // The lost sensor is alone at the second site.
            (
                "alone",
                [Some(week_ago), None],
                [since(week_ago), vec![false; times.len()]],
                ("a", Some((A, week_ago))),
            ),
            // One with a more recent record is beside it.
            (
                "beside a recent one",
                [Some(week_ago), Some(LOSS)],
                [vec![false; times.len()], vec![false; times.len()]],
                ("a", None),
            ),
            // It decides at the second site, and C does at the default one.
            (
                "in two sites",
                [None, Some(week_ago)],
                [since(week_ago), vec![false; times.len()]],
                ("b", Some((B, week_ago))),
            ),
            // The one that stays is quiet, and had decided nothing.
            (
                "before a quiet one",
                [Some(LOSS), Some(LOSS - 5 * DAY)],
                [vec![false; times.len()], vec![false; times.len()]],
                ("a", None),
            ),
        ];
        for (case, states, expected, (name, left)) in cases {
            let context = format!("{settings:?} {case}");
            let (f, default, east) = settings.three();
            settings.collect(&f, C, LOSS, LOSS);
            for ((name, sensor), state) in [("a", A), ("b", B)].into_iter().zip(states) {
                match state {
                    Some(time) => settings.collect(&f, sensor, time, time),
                    None => give(&f, name, OTHER, m(-500)),
                }
            }
            let read = |now| [&east, &default].map(|site| gaps(&f, site, &times, now));
            assert_eq!(read(LOSS), expected, "{context}");

            settings.before_loss(&f);
            give(&f, name, OTHER, LOSS);
            if settings.is_on_at_loss() {
                assert_eq!(read(LOSS), expected, "{context}");
                let kept = left.map_or_else(Vec::new, |(sensor, start)| {
                    settings.each_own(sensor, start + 1, LOSS)
                });
                assert_eq!(status_gaps(&f, CUSTOMER, LOSS), kept, "{context}");
                assert_eq!(gap_rows(&f, CUSTOMER)[1].len(), 1, "{context}");
            } else {
                assert_eq!(read(LOSS).concat(), vec![false; 2 * times.len()]);
                settings.after_loss(&f, &[]);
                assert_none(&gap_rows(&f, CUSTOMER).concat());
            }
        }
    }
}

#[test]
fn no_state_of_the_other_customer_holds_anything_back() {
    let times: Vec<i64> = (0..60).map(|n| LOSS + n * MINUTE).collect();
    let now = LOSS + 2 * HOUR;
    for settings in Settings::ALL {
        for (name, sensor, is_east) in PLACES {
            for with_another in [true, false] {
                let (f, default, east) = settings.three();
                let site = if is_east { &east } else { &default };
                settings.collect(&f, sensor, LOSS - HOUR, LOSS);
                query(&f, site);
                set_activity(&f, site, "10.0.0.1", LOSS + MINUTE, now);
                set_activity(&f, site, "10.0.0.2", LOSS - 30 * MINUTE, now);
                let others = beside(sensor, is_east);
                for (_, other) in &others {
                    settings.collect(&f, other, now, now);
                }
                settings.before_loss(&f);
                give(&f, name, OTHER, LOSS);
                if !with_another {
                    for (other, _) in &others {
                        give(&f, other, OTHER, LOSS);
                    }
                }
                let check = |addresses: usize, state: &str| {
                    let context =
                        format!("{settings:?} {sensor} {is_east} {with_another}, {state}");
                    assert_complete(&f, site, &times, now, &context);
                    let targets = f
                        .store
                        .dai_active_query_targets(CUSTOMER, site, now, 10)
                        .unwrap();
                    assert_eq!(targets.len(), addresses, "{context}");
                    let sites = status(&f, CUSTOMER, now).sites;
                    let found = sites.into_iter().find(|found| found.site == *site);
                    let waiting = found.unwrap().active_query.waiting_ips;
                    assert_eq!(waiting, addresses, "{context}");
                };
                if !settings.is_on_at_loss() {
                    check(0, "off");
                }
                let stay: Vec<_> = others.iter().map(|(_, other)| (*other, now)).collect();
                settings.after_loss(&f, if with_another { &stay } else { &[] });
                check(2, "right after it");

                for kind in EVIDENCE.into_iter().chain([ONLY_OWN, ONLY_OTHER]) {
                    set_cursor(&f, sensor, kind, BORDER, true);
                }
                set_last_record(&f, sensor, BORDER);
                check(2, "standing still");
                for kind in [Kind::DhcpLease, ONLY_OWN, ONLY_OTHER] {
                    set_earliest(&f, sensor, kind, LOSS);
                }
                check(2, "waiting");
                let kinds = f.dai().settings(OTHER).unwrap().enabled_observation_kinds();
                switch_other(&f, false, kinds);
                check(2, "the other one off");
            }
        }
    }
}

#[test]
fn a_sensor_counts_from_its_return_on_whatever_the_settings() {
    let back = LOSS + 3 * HOUR;
    let now = back + 2 * HOUR;
    let quiet = LOSS - 3 * DAY;
    for settings in Settings::ALL {
        for (name, sensor, is_east) in PLACES {
            for other in [now, quiet] {
                let context = format!("{settings:?} {sensor} {is_east} {other}");
                let (f, default, east) = settings.three();
                let site = if is_east { &east } else { &default };
                settings.collect(&f, sensor, LOSS - 20 * MINUTE, LOSS);
                set_gap(&f, sensor, Kind::Kerberos, m(0), m(5));
                let [(_, stays)] = beside(sensor, is_east)[..] else {
                    panic!("one other sensor is in each site");
                };
                settings.collect(&f, stays, other, other);
                let before: Vec<i64> = (0..100)
                    .map(|n| LOSS - 1 - n * HOUR)
                    .chain(minutes_before(LOSS))
                    .collect();
                // Up to the last moment before it is back.
                let between: Vec<i64> = (0..180)
                    .map(|n| LOSS + n * MINUTE)
                    .chain([back - 1])
                    .collect();
                let after: Vec<i64> = (0..100).map(|n| back + n * MINUTE).collect();
                let read = |times: &[i64]| gaps(&f, site, times, now);

                let at_loss = gaps(&f, site, &before, LOSS);
                settings.before_loss(&f);
                give(&f, name, OTHER, LOSS);
                settings.after_loss(&f, &[(stays, other)]);
                let (old, gone) = (read(&before), read(&between));
                if settings.is_on_at_loss() {
                    assert_eq!(old, at_loss, "{context}");
                } else if other == now {
                    let stored: Vec<bool> = before
                        .iter()
                        .map(|time| (m(0)..m(5)).contains(time))
                        .collect();
                    assert_eq!(old, stored, "{context}");
                }
                // The other sensor alone decides in between.
                assert_eq!(gone, vec![other == quiet; between.len()], "{context}");
                if settings.is_other_on() {
                    other_sends(&f, sensor, BORDER);
                }

                give(&f, name, CUSTOMER, back);
                for state in [back, back + 5 * MINUTE, now] {
                    settings.collect(&f, sensor, state, now);
                    assert_eq!(read(&before), old, "{context} {state}");
                    assert_eq!(read(&between), gone, "{context} {state}");
                    if other == quiet {
                        let named = gap_sensors(&f, site, back - 1, now);
                        assert_eq!(named, BTreeSet::from([stays.to_string()]), "{context}");
                    }
                    let expected: Vec<bool> = after.iter().map(|time| *time > state).collect();
                    assert_eq!(read(&after), expected, "{context} {state}");
                }
                settings.collect(&f, sensor, back, now);
                assert_eq!(
                    gap_sensors(&f, site, back + 1, now),
                    BTreeSet::from([sensor.to_string()]),
                    "{context}"
                );
                assert!(status_sensors(&f, CUSTOMER, now).contains(&sensor.to_string()));
                // What the other customer lost of it is that one's.
                let lost = (
                    sensor.to_string(),
                    Kind::DhcpLease,
                    BORDER + 5 * MINUTE + 1,
                    back,
                );
                let lost: Vec<_> = settings.is_other_on().then_some(lost).into_iter().collect();
                assert_eq!(status_gaps(&f, OTHER, now), lost, "{context}");
            }
        }
    }
}

#[test]
fn a_removed_sensor_keeps_its_time_by_the_settings_at_the_move() {
    let returned = m(-200);
    for settings in Settings::ALL {
        for moved in [LOSS, LOSS + 7 * DAY] {
            // The time the customer has the sensor begins before what is missing, or
            // after its compared time.
            for (is_new, cursor, start) in [
                (false, LOSS - 20 * MINUTE, LOSS - 20 * MINUTE + 1),
                (true, m(-400), returned),
            ] {
                let context = format!("{settings:?} {moved} {is_new}");
                let (f, default, _) = settings.three();
                give(&f, "b", OTHER, m(-500));
                if is_new {
                    give(&f, "c", OTHER, m(-300));
                    give(&f, "c", CUSTOMER, returned);
                }
                settings.collect(&f, A, LOSS, LOSS);
                settings.collect(&f, C, cursor, LOSS);
                set_gap(
                    &f,
                    C,
                    Kind::Kerberos,
                    returned + MINUTE,
                    returned + 2 * MINUTE,
                );
                let times: Vec<i64> = (-450..62).map(m).chain([start - 1, start]).collect();
                let after: Vec<i64> = (0..60).map(|n| LOSS + n * MINUTE).collect();
                let stored = returned + MINUTE..returned + 2 * MINUTE;
                let is_gap: Vec<bool> = times
                    .iter()
                    .map(|time| *time >= start || stored.contains(time))
                    .collect();
                assert_eq!(gaps(&f, &default, &times, LOSS), is_gap, "{context}");

                remove(&f, "c", LOSS);
                assert_eq!(gaps(&f, &default, &times, moved), is_gap, "{context}");
                assert_complete(&f, &default, &after, moved, &context);
                settings.before_loss(&f);
                put(&f, "c", OTHER, moved);

                let shown = status_gaps(&f, CUSTOMER, moved);
                if settings.is_on_at_loss() {
                    assert_eq!(gaps(&f, &default, &times, moved), is_gap, "{context}");
                    let mut kept = settings.each_own(C, start, LOSS);
                    if !is_new {
                        // The stored one is apart, and that of its kind comes first.
                        kept.insert(1, (C.to_string(), Kind::Kerberos, stored.start, stored.end));
                    }
                    assert_eq!(shown, kept, "{context}");
                } else {
                    assert_complete(&f, &default, &times, moved, &context);
                    settings.after_loss(&f, &[(A, LOSS)]);
                    let kept = [(C.to_string(), Kind::Kerberos, stored.start, stored.end)];
                    assert_eq!(shown, kept, "{context}");
                    assert_none(&gap_rows(&f, CUSTOMER)[1]);
                    let is_stored: Vec<bool> =
                        times.iter().map(|time| stored.contains(time)).collect();
                    assert_eq!(gaps(&f, &default, &times, moved), is_stored, "{context}");
                }
                assert_complete(&f, &default, &after, moved, &context);
                assert_none(&status_gaps(&f, OTHER, moved));
            }
        }
    }
}

#[test]
fn deleting_a_customer_removes_its_gaps_only_whatever_the_settings() {
    for settings in Settings::ALL {
        for deleted in [CUSTOMER, OTHER] {
            let context = format!("{settings:?} {deleted}");
            let (f, _, _) = settings.three();
            for (_, sensor) in THREE {
                settings.collect(&f, sensor, m(40), LOSS);
            }
            // From before the loss, also of a customer that is off then.
            set_gap(&f, B, Kind::Kerberos, m(0), m(5));
            set_gap_of(&f, OTHER, A, Kind::Kerberos, m(-10), m(-5));
            settings.before_loss(&f);
            give(&f, "a", OTHER, LOSS);
            give(&f, "c", OTHER, LOSS);
            settings.collect(&f, A, m(70), m(80));
            settings.collect(&f, C, m(70), m(80));
            give(&f, "c", CUSTOMER, m(90));

            // Whoever is on when it loses a sensor has a departure of it.
            for (customer, departures) in [
                (CUSTOMER, if settings.is_on_at_loss() { 2 } else { 0 }),
                (OTHER, usize::from(settings.is_other_on())),
            ] {
                let [gaps, found] = gap_rows(&f, customer);
                assert_ne!(gaps.len(), 0, "{context} {customer}");
                assert_eq!(found.len(), departures, "{context} {customer}");
            }
            let kept = CUSTOMER + OTHER - deleted;
            let before = gap_rows(&f, kept);
            let shown = status_gaps(&f, kept, m(100));
            assert_ne!(shown.len(), 0, "{context}");
            f.store.delete_dai_customer(deleted, &[]).unwrap();
            assert_none(&gap_rows(&f, deleted).concat());
            assert_eq!(gap_rows(&f, kept), before, "{context}");
            assert_eq!(status_gaps(&f, kept, m(100)), shown, "{context}");
        }
    }
}
