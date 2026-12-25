//! Tests of the channels of sites: writing them, their history and lookup, the
//! sites in use, and the removal of a site and of a customer's data.

use super::*;

/// The input ports of the channels.
pub(super) const P0: &str = "0000:3b:00.0";
pub(super) const P1: &str = "0000:3b:00.1";

pub(super) fn channel(sensor: &str, input_port: &str, channel_vlan: Option<u16>) -> ChannelMember {
    ChannelMember {
        sensor: sensor.to_string(),
        input_port: input_port.to_string(),
        channel_vlan,
    }
}

/// An update of the channels alone.
pub(super) fn channels_only(channels: &[ChannelMember]) -> DaiSiteUpdate<'_> {
    DaiSiteUpdate {
        channels: Some(channels),
        ..DaiSiteUpdate::default()
    }
}

/// The assignment of a sensor in `site` with `channels`, each an input port, a
/// tag and a site, in the order they are stored.
fn assigned(site: &str, channels: &[(&str, Option<u16>, &str)]) -> SensorSite {
    SensorSite {
        site: site.to_string(),
        channels: channels
            .iter()
            .map(|(input_port, channel_vlan, site)| ChannelSite {
                input_port: (*input_port).to_string(),
                channel_vlan: *channel_vlan,
                site: (*site).to_string(),
            })
            .collect(),
    }
}

impl Fixture {
    pub(super) fn create_with(
        &self,
        name: &str,
        sensors: &[&str],
        channels: &[ChannelMember],
        now: i64,
    ) -> Result<String> {
        self.dai()
            .create_site(CUSTOMER, name, &names(sensors), channels, &now)
    }

    pub(super) fn set_channels(
        &self,
        token: &str,
        channels: &[ChannelMember],
        now: i64,
    ) -> Result<()> {
        self.dai()
            .update_site(CUSTOMER, token, &channels_only(channels), &now)
    }

    pub(super) fn stored(&self, token: &str) -> DaiSite {
        self.store.dai_site(CUSTOMER, token).unwrap().unwrap()
    }

    fn channel_at(&self, channel: &ChannelMember, time: i64) -> Option<String> {
        self.channel_of(CUSTOMER, channel, time)
    }

    fn channel_of(&self, customer: u32, channel: &ChannelMember, time: i64) -> Option<String> {
        let ChannelMember {
            sensor,
            input_port,
            channel_vlan,
        } = channel;
        self.store
            .dai_channel_site(customer, sensor, input_port, *channel_vlan, time)
            .unwrap()
    }

    /// Asserts whether [`CUSTOMER`] is multi-site and its one site in use, by
    /// every way the crate asks for them, with device identification off and
    /// on.
    fn assert_in_use(&self, multi_site: bool, single_site: Option<&str>) {
        let single_site = single_site.map(str::to_string);
        for enabled in [false, true] {
            let revision = self.store.dai_settings(CUSTOMER).unwrap().revision;
            if self.store.dai_sites(CUSTOMER).unwrap().is_empty() {
                // A settings write would create the default site.
                assert!(!enabled || multi_site || single_site.is_none());
            } else {
                self.dai()
                    .set_settings(CUSTOMER, revision, &settings_update(enabled), &NOON)
                    .unwrap();
            }
            assert_eq!(
                self.store.dai_sites_in_use(CUSTOMER).unwrap(),
                DaiSitesInUse {
                    multi_site,
                    single_site: single_site.clone(),
                }
            );
            let dai = self.dai();
            let view = dai.customer_view(&self.db().snapshot(), CUSTOMER).unwrap();
            assert_eq!(
                (view.multi_site, &view.single_site),
                (multi_site, &single_site)
            );
            dai.read(|txn| {
                assert_eq!(dai.is_multi_site_in(txn, CUSTOMER)?, multi_site);
                assert_eq!(
                    dai.site_rules_in(txn, CUSTOMER)?.is_multi_site(),
                    multi_site
                );
                Ok(())
            })
            .unwrap();
        }
    }
}

/// Moves the node named `name` to `customer`.
fn move_node(f: &Fixture, name: &str, customer: u32) {
    change_node(f, name, |update| {
        update.profile = Some(NodeProfile {
            customer_id: customer,
            description: String::new(),
            hostname: format!("{name}.example"),
        });
    });
}

// ---- Writing ----

#[test]
fn a_site_with_sensors_and_channels_reads_back_after_a_reopen_and_a_restore() {
    let permit = acquire_db_permit();
    let (data, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut store = Store::new(data.path(), backup.path(), None).unwrap();
    let sensor = node(
        "a",
        CUSTOMER,
        "a.example",
        vec![agent("piglet", AgentKind::Sensor)],
    );
    store.node_map().put(&sensor).unwrap();
    // Two ports, two tags of one port, and one with and without a tag.
    let channels = [
        channel(A, P1, None),
        channel(A, P0, Some(4094)),
        channel(A, P0, Some(1)),
        channel(A, P0, None),
    ];
    let seoul = store
        .create_dai_site(CUSTOMER, "Seoul", &names(&[A]), &channels)
        .unwrap();
    let sites = store.dai_sites(CUSTOMER).unwrap();
    assert_eq!(
        sites.iter().find(|site| site.token == seoul),
        Some(&DaiSite {
            token: seoul.clone(),
            name: "Seoul".to_string(),
            sensors: names(&[A]),
            channels: channels.to_vec(),
            is_default: false,
        })
    );
    drop(store);
    store = Store::new(data.path(), backup.path(), None).unwrap();
    assert_eq!(store.dai_sites(CUSTOMER).unwrap(), sites);

    let later = i64::MAX;
    let site_of = |store: &Store, tag| {
        store
            .dai_channel_site(CUSTOMER, A, P0, tag, later)
            .unwrap()
            .unwrap()
    };
    store.backup(true, 3).unwrap();
    let busan = store
        .create_dai_site(CUSTOMER, "Busan", &[], &channels[2..])
        .unwrap();
    assert_eq!(site_of(&store, Some(1)), busan);
    store.restore_from_latest_backup().unwrap();
    assert_eq!(store.dai_sites(CUSTOMER).unwrap(), sites);
    assert_eq!(site_of(&store, Some(1)), seoul);
    drop(permit);
}

#[test]
fn channels_of_one_sensor_can_be_in_different_sites() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let all = [
        channel(A, P0, None),
        channel(A, P0, Some(10)),
        channel(A, P0, Some(20)),
        channel(A, P1, None),
        channel(A, P1, Some(10)),
    ];
    let sites: Vec<String> = all
        .iter()
        .enumerate()
        .map(|(i, channel)| {
            f.create_with(
                &format!("site {i}"),
                &[],
                std::slice::from_ref(channel),
                at(0, 0),
            )
            .unwrap()
        })
        .collect();
    for (channel, site) in all.iter().zip(&sites) {
        assert_eq!(f.stored(site).channels, std::slice::from_ref(channel));
        assert_eq!(f.channel_at(channel, at(5, 0)).as_ref(), Some(site));
    }
    assert_eq!(f.site_at(A, at(5, 0)), default);
    // Two channels of other sensors on the same port are others.
    assert_eq!(f.channel_at(&channel(B, P0, None), at(5, 0)), Some(default));
}

#[test]
fn invalid_channels_are_refused() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let kept = channel(B, P1, Some(7));
    let seoul = f
        .create_with("Seoul", &[A], std::slice::from_ref(&kept), at(0, 0))
        .unwrap();
    let good = channel(A, P0, Some(1));
    let mut cases = vec![(
        vec![good.clone(), channel(A, "", None)],
        DaiConfigError::EmptyChannelInputPort {
            channel: channel(A, "", None),
        },
    )];
    for vlan in [0, 4095, 4096, u16::MAX] {
        cases.push((
            vec![good.clone(), channel(A, P0, Some(vlan))],
            DaiConfigError::ChannelVlanOutOfRange {
                channel: channel(A, P0, Some(vlan)),
            },
        ));
    }
    for tag in [None, Some(4094)] {
        cases.push((
            vec![channel(A, P0, tag), good.clone(), channel(A, P0, tag)],
            DaiConfigError::DuplicateChannel {
                channel: channel(A, P0, tag),
            },
        ));
    }
    for sensor in [D, NOT_A_SENSOR, "unknown", ""] {
        cases.push((
            vec![good.clone(), channel(sensor, P0, None)],
            DaiConfigError::ChannelNotOfCustomer {
                channel: channel(sensor, P0, None),
            },
        ));
    }
    let before = f.dump();
    for (channels, expected) in &cases {
        for err in [
            f.create_with("Busan", &[B], channels, at(1, 0))
                .unwrap_err(),
            f.set_channels(&seoul, channels, at(1, 0)).unwrap_err(),
            f.set_channels(&default, channels, at(1, 0)).unwrap_err(),
        ] {
            assert_eq!(dai_error(&err), expected);
        }
    }
    // The other refusals with channels in the request.
    let err = f
        .create_with("Seoul", &[], std::slice::from_ref(&kept), at(1, 0))
        .unwrap_err();
    assert!(matches!(
        dai_error(&err),
        DaiConfigError::DuplicateSiteName { .. }
    ));
    let err = f.set_channels("unknown0", &[kept], at(1, 0)).unwrap_err();
    assert!(matches!(
        dai_error(&err),
        DaiConfigError::SiteNotFound { .. }
    ));
    assert_eq!(f.dump(), before);
}

#[test]
fn an_update_changes_only_what_it_gives() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let channels = [channel(A, P0, None), channel(A, P0, Some(3))];
    for token in [
        f.create_with("Seoul", &[A], &channels, at(0, 0)).unwrap(),
        default,
    ] {
        f.set_channels(&token, &channels, at(0, 0)).unwrap();
        let mut expected = f.stored(&token);
        assert_eq!(expected.channels, channels);
        // Nothing given.
        f.dai()
            .update_site(CUSTOMER, &token, &DaiSiteUpdate::default(), &at(0, 0))
            .unwrap();
        assert_eq!(f.stored(&token), expected);
        if !expected.is_default {
            f.update(&token, "Busan", &[B], at(0, 0)).unwrap();
            expected.name = "Busan".to_string();
            expected.sensors = names(&[B]);
            assert_eq!(f.stored(&token), expected);
            let update = DaiSiteUpdate {
                name: Some("Daegu"),
                ..DaiSiteUpdate::default()
            };
            f.dai()
                .update_site(CUSTOMER, &token, &update, &at(0, 0))
                .unwrap();
            expected.name = "Daegu".to_string();
            assert_eq!(f.stored(&token), expected);
        }
        // Replaced, then removed.
        for channels in [&[channel(C, P1, Some(9))][..], &[]] {
            f.set_channels(&token, channels, at(0, 0)).unwrap();
            expected.channels = channels.to_vec();
            assert_eq!(f.stored(&token), expected);
        }
    }
}

#[test]
fn a_write_takes_sensors_and_channels_from_other_sites() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let (one, two, three) = (
        channel(A, P0, None),
        channel(B, P0, None),
        channel(C, P0, None),
    );
    let seoul = f
        .create_with("Seoul", &[A, B], &[one.clone(), two.clone()], at(0, 0))
        .unwrap();
    f.set_channels(&default, std::slice::from_ref(&three), at(0, 0))
        .unwrap();
    let epochs = f.epochs(&[A, B, C, D]);

    // A sensor and a channel of a named site, and one of the default site.
    let busan = f
        .create_with("Busan", &[A], &[two.clone(), three.clone()], at(1, 0))
        .unwrap();
    assert_eq!(f.stored(&seoul).sensors, names(&[B]));
    assert_eq!(f.stored(&seoul).channels, std::slice::from_ref(&one));
    assert_eq!(f.stored(&seoul).name, "Seoul");
    assert_eq!(f.stored(&busan).sensors, names(&[A]));
    assert_eq!(f.stored(&busan).channels, [two.clone(), three.clone()]);
    assert_eq!(f.stored(&default).channels, []);
    let bumped: Vec<u64> = epochs[..3].iter().map(|epoch| epoch + 1).collect();
    assert_eq!(f.epochs(&[A, B, C]), bumped);
    assert_eq!(f.epochs(&[D]), epochs[3..]);
    assert_eq!(f.site_at(A, at(5, 0)), busan);
    assert_eq!(f.channel_at(&one, at(5, 0)).as_ref(), Some(&seoul));
    assert_eq!(f.channel_at(&two, at(5, 0)).as_ref(), Some(&busan));

    // The sensor alone, then a channel alone, by an update, also into the
    // default site.
    f.update(&seoul, "Seoul", &[A, B], at(2, 0)).unwrap();
    assert_eq!(f.stored(&busan).sensors, names(&[]));
    assert_eq!(f.stored(&busan).channels.len(), 2);
    f.set_channels(&seoul, std::slice::from_ref(&two), at(2, 0))
        .unwrap();
    assert_eq!(f.stored(&busan).channels, std::slice::from_ref(&three));
    f.set_channels(&default, &[two.clone(), one.clone()], at(2, 0))
        .unwrap();
    assert_eq!(f.stored(&seoul).channels, []);
    assert_eq!(f.stored(&default).channels, [two, one]);
}

#[test]
fn a_moved_sensor_leaves_its_listed_channels_where_they_are() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let (old, new, third, unlisted) = (
        channel(A, P0, Some(1)),
        channel(A, P0, Some(2)),
        channel(A, P0, Some(3)),
        channel(A, P0, None),
    );
    let seoul = f
        .create_with("Seoul", &[A], std::slice::from_ref(&old), at(0, 0))
        .unwrap();
    let busan = f
        .create_with("Busan", &[], std::slice::from_ref(&new), at(0, 0))
        .unwrap();
    let daegu = f
        .create_with("Daegu", &[], std::slice::from_ref(&third), at(0, 0))
        .unwrap();
    let sites =
        |time| [&old, &new, &third, &unlisted].map(|channel| f.channel_at(channel, time).unwrap());
    let before = [&seoul, &busan, &daegu, &seoul].map(String::clone);
    assert_eq!(sites(at(5, 0)), before);
    f.update(&busan, "Busan", &[A], at(6, 0)).unwrap();
    assert_eq!(f.stored(&seoul).channels, std::slice::from_ref(&old));
    assert_eq!(sites(at(9, 59)), before);
    assert_eq!(
        sites(at(10, 0)),
        [&seoul, &busan, &daegu, &busan].map(String::clone)
    );
    // Back to the default site.
    f.update(&busan, "Busan", &[], at(11, 0)).unwrap();
    assert_eq!(
        sites(at(15, 0)),
        [&seoul, &busan, &daegu, &default].map(String::clone)
    );
}

#[test]
fn a_policy_looks_at_the_sites_of_its_sensors_after_the_whole_write() {
    let f = setup();
    let seoul = f.create("Seoul", &[A, B], at(0, 0)).unwrap();
    let id = f.insert_policy(policy("p", &[A, B])).unwrap();
    let before = f.dump();
    for err in [
        f.create("Busan", &[A], at(6, 0)).unwrap_err(),
        f.update(&seoul, "Seoul", &[B], at(6, 0)).unwrap_err(),
    ] {
        assert_eq!(
            dai_error(&err),
            &DaiConfigError::PoliciesLoseSensors {
                policies: vec![(id, "p".to_string())],
            }
        );
    }
    assert_eq!(f.dump(), before);
    // Both at once, out of another site.
    let busan = f.create("Busan", &[B, A], at(6, 0)).unwrap();
    assert_eq!(f.stored(&seoul).sensors, names(&[]));
    assert_eq!(f.stored(&busan).sensors, names(&[B, A]));
    // A channel of one of the sensors elsewhere refuses no site write, and a
    // policy save only as long as it gives no site.
    f.set_channels(&seoul, &[channel(A, P0, None)], at(6, 0))
        .unwrap();
    let mut other = policy("q", &[A, B]);
    let err = f.insert_policy(other.clone()).unwrap_err();
    assert!(matches!(
        policy_error(&err),
        TimeSeriesGenerationPolicyError::SiteRequired { .. }
    ));
    other.site = Some(busan);
    f.insert_policy(other).unwrap();
}

#[test]
fn concurrent_writes_that_claim_a_channel_leave_it_in_one_site() {
    let f = setup();
    let claimed = [channel(A, P0, Some(5))];
    let tokens: Vec<String> = ["Seoul", "Busan"]
        .iter()
        .map(|name| f.create(name, &[], at(0, 0)).unwrap())
        .collect();
    std::thread::scope(|scope| {
        for token in &tokens {
            scope.spawn(|| {
                for _ in 0..20 {
                    f.set_channels(token, &claimed, at(1, 0)).unwrap();
                }
            });
        }
    });
    let holders: Vec<DaiSite> = f
        .store
        .dai_sites(CUSTOMER)
        .unwrap()
        .into_iter()
        .filter(|site| !site.channels.is_empty())
        .collect();
    let [holder] = &holders[..] else {
        panic!("not in one site: {holders:?}");
    };
    assert_eq!(holder.channels, claimed);
    assert_eq!(
        f.channel_at(&claimed[0], at(5, 0)).as_ref(),
        Some(&holder.token)
    );

    // A write that commits between the checks and the commit of another.
    let (first, second) = (tokens[0].clone(), &tokens[1]);
    let claim = claimed.clone();
    set_after_checks_hook(Box::new(move |db| {
        Dai::open(db)
            .unwrap()
            .update_site(CUSTOMER, &first, &channels_only(&claim), &at(6, 0))
            .unwrap();
    }));
    f.set_channels(second, &claimed, at(6, 0)).unwrap();
    assert_eq!(f.stored(&tokens[0]).channels, []);
    assert_eq!(f.stored(second).channels, claimed);
}

// ---- History and lookup ----

#[test]
fn a_channel_change_alone_adds_a_history_row() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let (tagged, untagged) = (channel(A, P0, Some(9)), channel(A, P0, None));
    // Added at 12:02.
    let seoul = f
        .create_with("Seoul", &[], &[tagged.clone(), untagged.clone()], at(2, 0))
        .unwrap();
    // Moved at 12:07.
    let busan = f
        .create_with("Busan", &[], std::slice::from_ref(&tagged), at(7, 0))
        .unwrap();
    // Removed at 12:12.
    f.set_channels(&busan, &[], at(12, 0)).unwrap();
    f.set_channels(&seoul, &[], at(12, 30)).unwrap();
    let row = |minutes, channels: &[_]| {
        (
            A.to_string(),
            at(minutes, 0),
            CUSTOMER,
            assigned(&default, channels),
        )
    };
    assert_eq!(
        f.history(),
        [
            row(5, &[(P0, None, &seoul), (P0, Some(9), &seoul)]),
            row(10, &[(P0, None, &seoul), (P0, Some(9), &busan)]),
            row(15, &[]),
        ]
    );
    for (time, tagged_site, untagged_site) in [
        (at(0, 0), &default, &default),
        (at(5, 0) - 1, &default, &default),
        (at(5, 0), &seoul, &seoul),
        (at(5, 0) + 1, &seoul, &seoul),
        (at(10, 0) - 1, &seoul, &seoul),
        (at(10, 0), &busan, &seoul),
        (at(15, 0) - 1, &busan, &seoul),
        (at(15, 0), &default, &default),
        (at(600, 0), &default, &default),
    ] {
        assert_eq!(f.channel_at(&tagged, time).as_ref(), Some(tagged_site));
        assert_eq!(f.channel_at(&untagged, time).as_ref(), Some(untagged_site));
        assert_eq!(f.site_at(A, time), default);
    }
    // A channel listed in the site of its sensor changes the assignment too.
    f.set_channels(&default, &[untagged], at(16, 0)).unwrap();
    assert_eq!(f.history()[3], row(20, &[(P0, None, &default)]));
}

#[test]
fn a_second_channel_change_before_the_boundary_replaces_the_first() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let moved = [channel(A, P0, None)];
    let seoul = f.create_with("Seoul", &[], &moved, at(1, 0)).unwrap();
    let busan = f.create_with("Busan", &[], &moved, at(2, 0)).unwrap();
    // Another sensor's change leaves A's row.
    f.update(&seoul, "Seoul", &[B], at(3, 0)).unwrap();
    let expected = [
        (
            A.to_string(),
            at(5, 0),
            CUSTOMER,
            assigned(&default, &[(P0, None, &busan)]),
        ),
        (B.to_string(), at(5, 0), CUSTOMER, sensor_only(&seoul)),
    ];
    assert_eq!(f.history(), expected);
    // Moved at 12:06 and back at 12:07: the row at 12:10 has the state before.
    f.set_channels(&seoul, &moved, at(6, 0)).unwrap();
    assert_eq!(f.channel_at(&moved[0], at(10, 0)), Some(seoul));
    f.set_channels(&busan, &moved, at(7, 0)).unwrap();
    let history = f.history();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0], expected[0]);
    assert_eq!(history[1].1, at(10, 0));
    assert_eq!(history[1].3, expected[0].3);
}

#[test]
fn a_channel_reads_its_site_then_that_of_the_sensor_then_the_default() {
    let f = setup();
    // Without a default site and without history.
    let tagged = channel(A, P0, Some(1));
    assert_eq!(f.channel_at(&tagged, at(5, 0)), None);
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    assert_eq!(f.channel_at(&tagged, at(5, 0)).as_ref(), Some(&default));

    let busan = f
        .create_with("Busan", &[], std::slice::from_ref(&tagged), at(0, 0))
        .unwrap();
    let seoul = f.create("Seoul", &[A], at(0, 0)).unwrap();
    let time = at(5, 0);
    assert_eq!(f.channel_at(&tagged, time).as_ref(), Some(&busan));
    for unlisted in [
        channel(A, P0, None),
        channel(A, P0, Some(2)),
        channel(A, P1, Some(1)),
        // As in imported data.
        channel(A, "", None),
        channel(A, "", Some(1)),
    ] {
        assert_eq!(f.channel_at(&unlisted, time).as_ref(), Some(&seoul));
    }
    // A sensor without history, and one of another customer.
    for sensor in [B, D] {
        assert_eq!(
            f.channel_at(&channel(sensor, P0, Some(1)), time).as_ref(),
            Some(&default)
        );
    }
    assert_eq!(f.channel_of(OTHER_CUSTOMER, &tagged, time), None);
}

#[test]
fn the_histories_of_two_customers_for_one_sensor_stand_side_by_side() {
    for other_first in [false, true] {
        let f = setup();
        let port = channel(A, P0, None);
        let default = f.store.ensure_default_site(CUSTOMER).unwrap();
        let other_default = f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
        let seoul = f
            .create_with("Seoul", &[A], std::slice::from_ref(&port), at(0, 0))
            .unwrap();
        move_node(&f, "a", OTHER_CUSTOMER);
        // Both write before 12:10.
        let leave = || {
            let update = DaiSiteUpdate {
                name: None,
                sensors: Some(&[]),
                channels: Some(&[]),
            };
            f.dai()
                .update_site(CUSTOMER, &seoul, &update, &at(6, 0))
                .unwrap();
        };
        let join = || {
            f.dai()
                .create_site(
                    OTHER_CUSTOMER,
                    "Other",
                    &names(&[A]),
                    std::slice::from_ref(&port),
                    &at(7, 0),
                )
                .unwrap()
        };
        let other = if other_first {
            let other = join();
            leave();
            other
        } else {
            leave();
            join()
        };
        let row =
            |minutes, customer, assignment| (A.to_string(), at(minutes, 0), customer, assignment);
        assert_eq!(
            f.history(),
            [
                row(5, CUSTOMER, assigned(&seoul, &[(P0, None, &seoul)])),
                row(10, CUSTOMER, sensor_only(&default)),
                row(10, OTHER_CUSTOMER, assigned(&other, &[(P0, None, &other)])),
            ]
        );
        for (time, ours, theirs) in [
            (at(4, 59), &default, &other_default),
            (at(5, 0), &seoul, &other_default),
            (at(10, 0), &default, &other),
        ] {
            assert_eq!(f.site_at(A, time), *ours);
            assert_eq!(f.channel_at(&port, time).as_ref(), Some(ours));
            assert_eq!(
                f.store
                    .dai_sensor_site(OTHER_CUSTOMER, A, time)
                    .unwrap()
                    .as_ref(),
                Some(theirs)
            );
            assert_eq!(
                f.channel_of(OTHER_CUSTOMER, &port, time).as_ref(),
                Some(theirs)
            );
        }
        // Deleting one customer leaves the row of the other.
        f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        assert_eq!(
            f.history(),
            [row(
                10,
                OTHER_CUSTOMER,
                assigned(&other, &[(P0, None, &other)])
            )]
        );
    }
}

// ---- The sites in use ----

#[test]
fn the_sites_of_listed_channels_are_in_use() {
    let f = setup();
    // No stored site.
    f.assert_in_use(false, None);
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.assert_in_use(false, Some(&default));
    let seoul = f.create("Seoul", &[A, B, C], at(0, 0)).unwrap();
    f.assert_in_use(false, Some(&seoul));
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    let port = [channel(A, P0, None)];
    // In the site of its sensor, in another one, in the default site.
    for (site, multi_site) in [(&seoul, false), (&busan, true), (&default, true)] {
        f.set_channels(site, &port, at(0, 0)).unwrap();
        f.assert_in_use(multi_site, (!multi_site).then_some(seoul.as_str()));
    }
    // The site table counts at once, before the change takes effect.
    f.set_channels(&default, &[], at(1, 0)).unwrap();
    f.assert_in_use(false, Some(&seoul));
}

#[test]
fn a_sensor_only_a_channel_names_does_not_add_its_own_site() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f
        .create_with("Seoul", &[A, B], &[channel(C, P0, None)], at(0, 0))
        .unwrap();
    // C itself is in the default site.
    f.assert_in_use(true, None);
    move_node(&f, "c", OTHER_CUSTOMER);
    f.assert_in_use(false, Some(&seoul));
    // A channel of it in another site still counts.
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    f.dai()
        .write(|txn| {
            let mut site = f.stored(&seoul);
            let channels = std::mem::take(&mut site.channels);
            f.dai().put_site(txn, CUSTOMER, &site)?;
            let mut site = f.stored(&busan);
            site.channels = channels;
            f.dai().put_site(txn, CUSTOMER, &site)
        })
        .unwrap();
    f.assert_in_use(true, None);
    // Without a sensor, the site of the channel is the one in use.
    f.update(&seoul, "Seoul", &[], at(0, 0)).unwrap();
    for name in ["a", "b"] {
        move_node(&f, name, OTHER_CUSTOMER);
    }
    f.assert_in_use(false, Some(&busan));
    f.set_channels(&busan, &[], at(0, 0)).unwrap();
    f.assert_in_use(false, Some(&default));
}

// ---- Removal and deletion ----

#[test]
fn a_site_a_channel_uses_is_not_removed() {
    let f = setup();
    let dai = f.dai();
    let port = [channel(A, P0, Some(8))];
    let seoul = f.create_with("Seoul", &[], &port, at(2, 0)).unwrap();
    let before = f.dump();
    let err = dai.remove_site(CUSTOMER, &seoul, &at(10, 0)).unwrap_err();
    assert_eq!(
        dai_error(&err),
        &DaiConfigError::SiteHasChannels {
            token: seoul.clone()
        }
    );
    assert_eq!(f.dump(), before);
    // Taken out at 12:12: in effect until 12:15. Seen from 12:03, the row at
    // 12:05 is scheduled.
    f.set_channels(&seoul, &[], at(12, 0)).unwrap();
    let before = f.dump();
    for now in [at(3, 0), at(12, 0), at(14, 59)] {
        let err = dai.remove_site(CUSTOMER, &seoul, &now).unwrap_err();
        assert_eq!(
            dai_error(&err),
            &DaiConfigError::SiteStillAssigned {
                token: seoul.clone()
            }
        );
    }
    assert_eq!(f.dump(), before);
    dai.remove_site(CUSTOMER, &seoul, &at(15, 0)).unwrap();
    // The past stays readable.
    assert_eq!(f.channel_at(&port[0], at(14, 59)), Some(seoul));
}

#[test]
fn deleting_a_customer_removes_its_channels_and_history() {
    let f = setup();
    let dai = f.dai();
    // B and C are named by channels alone, and neither is the customer's any
    // more: B has no node, and C is a sensor of the other customer.
    f.create_with(
        "Seoul",
        &[A],
        &[
            channel(A, P0, None),
            channel(B, P0, None),
            channel(C, P0, None),
        ],
        at(0, 0),
    )
    .unwrap();
    change_node(&f, "b", |update| update.profile = None);
    move_node(&f, "c", OTHER_CUSTOMER);
    dai.create_site(
        OTHER_CUSTOMER,
        "Other",
        &names(&[D]),
        &[channel(C, P0, None), channel(D, P1, Some(2))],
        &at(0, 0),
    )
    .unwrap();
    let names = dai.deletion_names(CUSTOMER, &[]).unwrap();
    assert_eq!(names.own, BTreeSet::from([A.to_string(), B.to_string()]));
    assert_eq!(names.collected_of_others, BTreeSet::from([C.to_string()]));
    let others = other_rows(&f);
    assert!(f.store.dai_sensor_config_epoch(B).unwrap() > 0);

    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(customer_rows(&f, CUSTOMER), Vec::new());
    assert_eq!(f.store.dai_sites(CUSTOMER).unwrap(), Vec::new());
    assert!(
        f.history()
            .iter()
            .all(|(_, _, customer, _)| *customer == OTHER_CUSTOMER)
    );
    assert_eq!(f.store.dai_sensor_config_epoch(B).unwrap(), 0);
    assert_eq!(other_rows(&f), others);
}
