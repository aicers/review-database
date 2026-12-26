//! Tests of the reads that ask which sensors belong to a site, with sensors
//! whose channels are in other sites.

use super::*;

pub(super) fn channel(sensor: &str) -> ChannelMember {
    ChannelMember {
        sensor: sensor.to_string(),
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan: Some(210),
    }
}

/// Returns a store with A and B in the default site and a channel of A in the
/// second site from 12:05 on, and both sites.
fn channel_setup() -> (Fixture, String, String) {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[], &[channel(A)], &m(2))
        .unwrap();
    (f, default, east)
}

/// Takes the channel out of `site`, effective at 12:35.
fn take_out(f: &Fixture, site: &str) {
    let update = DaiSiteUpdate {
        channels: Some(&[]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, site, &update, &m(32))
        .unwrap();
}

#[test]
fn the_compared_time_of_a_site_counts_the_sensors_of_its_channels() {
    let (f, default, east) = channel_setup();
    collecting(&f, A, m(1));
    collecting(&f, B, m(50));
    let cause = |site: &str, time| {
        compared_cause(&f, at(Some(site), "10.0.0.1", time)).map(|cause| cause.0)
    };
    for time in [m(5) - 1, m(5), m(20)] {
        // A stays in its own site as well.
        assert_eq!(cause(&default, time).as_deref(), Some(A));
        // Before the boundary no sensor belongs to the second site.
        let expected = (time >= m(5)).then_some(A);
        assert_eq!(cause(&east, time).as_deref(), expected);
    }
    let item = at(Some(&east), "10.0.0.1", m(5));
    assert_eq!(answer(&f, item).kind, DaiSubjectKind::EvidenceGap);
    take_out(&f, &east);
    assert_eq!(cause(&east, m(35) - 1).as_deref(), Some(A));
    assert_eq!(cause(&east, m(35)), None);
    assert_eq!(cause(&default, m(35)).as_deref(), Some(A));
}

#[test]
fn a_skipped_range_is_a_gap_at_the_sites_of_the_channels() {
    let (f, default, east) = channel_setup();
    take_out(&f, &east);
    collecting(&f, A, m(59));
    collecting(&f, B, m(59));
    let gaps = [(m(0), m(4)), (m(4), m(6)), (m(20), m(21)), (m(35), m(40))];
    for (start, end) in gaps {
        set_gap(&f, A, Kind::DhcpLease, start, end);
    }
    let skipped = |site: &str, item: fn(&str) -> DaiResolveItem| -> Vec<(i64, i64)> {
        causes(&f, item(site))
            .into_iter()
            .map(|cause| match cause {
                DaiGapCause::SkippedByCatchup {
                    sensor, start, end, ..
                } => {
                    assert_eq!(sensor, A);
                    (start, end)
                }
                cause @ DaiGapCause::AfterComparedTime { .. } => panic!("{cause:?}"),
            })
            .collect()
    };
    let whole = |site: &str| window(Some(site), "10.0.0.1", m(0), m(50));
    assert_eq!(skipped(&default, whole), gaps);
    assert_eq!(skipped(&east, whole), gaps[1..3]);
    // The part of a range before the boundary is no gap there.
    let before = |site: &str| at(Some(site), "10.0.0.1", m(5) - 1);
    assert_eq!(skipped(&default, before), gaps[1..2]);
    assert_none(&skipped(&east, before));
    assert_eq!(
        skipped(&east, |site| at(Some(site), "10.0.0.1", m(5))),
        gaps[1..2]
    );
}

#[test]
fn the_collection_status_lists_a_sensor_at_the_sites_of_its_channels() {
    let (f, default, east) = channel_setup();
    set_cursor(&f, A, Kind::DhcpLease, m(30), true);
    set_cursor(&f, A, Kind::Kerberos, m(30), false);
    set_last_record(&f, A, NOW - 3 * DAY);
    set_cursor(&f, B, Kind::DhcpLease, m(30), true);
    set_last_record(&f, B, m(30));
    let time = m(3);
    f.put(
        super::super::super::super::DAI_SENSOR_KIND_STATE,
        &pair_key(A, Kind::DhcpLease),
        &time,
    );
    let at_site = |now, token: &str| {
        let status = f.store.dai_collection_status(CUSTOMER, now).unwrap();
        // Each sensor has one entry, with its own site.
        let sensors: Vec<_> = status
            .sensors
            .iter()
            .map(|s| (s.sensor.as_str(), s.site.as_deref()))
            .collect();
        assert_eq!(
            sensors,
            [(A, Some(default.as_str())), (B, Some(default.as_str()))]
        );
        let site = status.sites.into_iter().find(|s| s.site == token).unwrap();
        let receipt = site.receipts[0].clone();
        (
            receipt.time.zip(receipt.sensor),
            site.quiet_sensors,
            site.unsent_pairs,
        )
    };
    let received = Some((time, A.to_string()));
    let unsent = vec![(A.to_string(), Kind::Kerberos)];
    let nothing = (None, Vec::new(), Vec::new());
    let of_a_alone = (received.clone(), Vec::new(), unsent.clone());
    // Of the default site A is left out as quiet, since B is not.
    let of_both = (received, vec![A.to_string()], unsent);
    assert_eq!(at_site(m(5) - 1, &east), nothing);
    assert_eq!(at_site(m(5), &east), of_a_alone);
    assert_eq!(at_site(NOW, &default), of_both);
    take_out(&f, &east);
    assert_eq!(at_site(m(35) - 1, &east), of_a_alone);
    assert_eq!(at_site(m(35), &east), nothing);
    assert_eq!(at_site(m(35), &default), of_both);
}

/// Removes A's node, so nothing but a channel names A for [`CUSTOMER`].
/// Removes the node of A long before the times the tests ask for.
fn remove_a(f: &Fixture) {
    let mut nodes = f.store.node_map();
    nodes.set_clock(m(-600));
    let old = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| crate::sensor_name(node).as_deref() == Some(A))
        .unwrap();
    nodes.remove(old.id).unwrap();
}

/// Moves A to [`OTHER`] at [`NOW`].
pub(super) fn move_a_away(f: &Fixture) {
    remove_a(f);
    let mut nodes = f.store.node_map();
    nodes.set_clock(NOW);
    nodes.put(&node("a", OTHER, "a.example")).unwrap();
}

/// Returns the sensor of the compared-time cause and the skipped ranges of A,
/// of 10.0.0.1 at `site` at `time`, as resolved at `now`.
fn gaps_at(f: &Fixture, site: &str, time: i64, now: i64) -> (Option<String>, Vec<(i64, i64)>) {
    let options = crate::DaiResolveOptions {
        with_explanation: true,
        ..Default::default()
    };
    let answer = f
        .store
        .dai_resolve(CUSTOMER, &[at(Some(site), "10.0.0.1", time)], options, now)
        .unwrap()
        .remove(0)
        .unwrap();
    let mut compared = None;
    let mut skipped = Vec::new();
    for cause in answer.explanation.unwrap().gap_causes {
        match cause {
            DaiGapCause::AfterComparedTime { sensor, .. } => compared = Some(sensor),
            DaiGapCause::SkippedByCatchup {
                sensor, start, end, ..
            } => {
                assert_eq!(sensor, A);
                skipped.push((start, end));
            }
        }
    }
    (compared, skipped)
}

#[test]
fn a_sensor_that_leaves_the_customer_keeps_its_gaps_at_its_own_site() {
    let (f, default, east) = channel_setup();
    collecting(&f, A, m(1));
    collecting(&f, B, m(50));
    let (early, late) = ((m(-4), m(-2)), (m(20), m(21)));
    for (start, end) in [early, late] {
        set_gap(&f, A, Kind::DhcpLease, start, end);
    }
    let of_a = Some(A.to_string());
    // Before the channel joins the second site, and after.
    assert_eq!(gaps_at(&f, &default, m(-3), NOW), (None, vec![early]));
    assert_eq!(gaps_at(&f, &default, m(3), NOW), (of_a.clone(), Vec::new()));
    assert_eq!(
        gaps_at(&f, &default, m(20), NOW),
        (of_a.clone(), vec![late])
    );
    for time in [m(-3), m(3)] {
        assert_eq!(gaps_at(&f, &east, time, NOW), (None, Vec::new()));
    }
    assert_eq!(gaps_at(&f, &east, m(20), NOW), (of_a, vec![late]));

    // Its state is another customer's after the move, whatever it is, and what it
    // had not delivered is a gap of each kind.
    move_a_away(&f);
    for state in [m(1), NOW] {
        collecting(&f, A, state);
        let lost = vec![(m(1) + 1, NOW); 3];
        assert_eq!(gaps_at(&f, &default, m(-3), NOW), (None, vec![early]));
        assert_eq!(gaps_at(&f, &default, m(1), NOW), (None, Vec::new()));
        for time in [m(3), m(20)] {
            assert_eq!(gaps_at(&f, &default, time, NOW), (None, lost.clone()));
        }
        for time in [m(-3), m(3)] {
            assert_eq!(gaps_at(&f, &east, time, NOW), (None, Vec::new()));
        }
        assert_eq!(gaps_at(&f, &east, m(20), NOW), (None, lost));
    }
}

#[test]
fn a_sensor_counts_until_the_removal_of_its_last_channel_takes_effect() {
    let (f, default, east) = channel_setup();
    remove_a(&f);
    collecting(&f, A, m(1));
    collecting(&f, B, m(50));
    let (early, across) = ((m(20), m(21)), (m(34), m(36)));
    for (start, end) in [early, across] {
        set_gap(&f, A, Kind::DhcpLease, start, end);
    }
    take_out(&f, &east);
    let of_a = Some(A.to_string());
    // Resolved before the removal takes effect, at the boundary and long after
    // it, the times before the boundary have the same gaps.
    for now in [m(33), m(35), NOW, NOW + HOUR] {
        for site in [&default, &east] {
            assert_eq!(
                gaps_at(&f, site, m(20), now),
                (of_a.clone(), vec![early]),
                "{site} at {now}"
            );
            assert_eq!(
                gaps_at(&f, site, m(35) - 1, now),
                (of_a.clone(), vec![across]),
                "{site} at {now}"
            );
            // From the boundary on A is no sensor of the customer.
            assert_eq!(
                gaps_at(&f, site, m(35), now),
                (None, Vec::new()),
                "{site} at {now}"
            );
        }
    }
}

#[test]
fn the_collection_status_keeps_a_sensor_until_its_last_channel_leaves() {
    let (f, default, east) = channel_setup();
    remove_a(&f);
    set_cursor(&f, A, Kind::DhcpLease, m(30), true);
    set_cursor(&f, A, Kind::Kerberos, m(30), false);
    set_last_record(&f, A, m(30));
    set_gap(&f, A, Kind::DhcpLease, m(20), m(21));
    f.put(
        super::super::super::super::DAI_SENSOR_KIND_STATE,
        &pair_key(A, Kind::DhcpLease),
        &m(3),
    );
    take_out(&f, &east);
    for (now, is_known) in [(m(33), true), (m(35) - 1, true), (m(35), false)] {
        let status = f.store.dai_collection_status(CUSTOMER, now).unwrap();
        let is_listed = status.sensors.iter().any(|entry| entry.sensor == A);
        assert_eq!(is_listed, is_known);
        assert_eq!(status.catchup_gaps.len(), usize::from(is_known));
        for token in [&default, &east] {
            let site = status.sites.iter().find(|s| s.site == *token).unwrap();
            let receipt = &site.receipts[0];
            assert_eq!(receipt.time, is_known.then_some(m(3)));
            assert_eq!(receipt.sensor.as_deref(), is_known.then_some(A));
            let unsent = (A.to_string(), Kind::Kerberos);
            assert_eq!(site.unsent_pairs.contains(&unsent), is_known);
        }
    }
}

/// Turns active queries on at `site` for 10.0.0.0/16.
pub(super) fn query(f: &Fixture, site: &str) {
    let networks = f.store.customer_networks_map();
    let revision = networks
        .get(CUSTOMER)
        .unwrap()
        .as_ref()
        .map_or(1, |set| set.revision + 1);
    let network = OwnedNetwork {
        name: "intranet".to_string(),
        network_type: NetworkType::Intranet,
        group: crate::HostNetworkGroup::new(
            Vec::new(),
            vec!["10.0.0.0/8".parse().unwrap()],
            Vec::new(),
        ),
    };
    networks.replace(CUSTOMER, revision, vec![network]).unwrap();
    f.store
        .set_dai_active_query_settings(CUSTOMER, 0, true, &[])
        .unwrap();
    f.store
        .set_dai_active_query_site(
            CUSTOMER,
            site,
            0,
            &["10.0.0.0/16".parse().unwrap()],
            &[],
            20,
        )
        .unwrap();
}

#[test]
fn active_query_targets_wait_for_the_sensors_of_the_channels() {
    let (f, _, east) = channel_setup();
    query(&f, &east);
    let targets = || {
        f.store
            .dai_active_query_targets(CUSTOMER, &east, NOW, 10)
            .unwrap()
    };
    collecting(&f, B, NOW);
    collecting(&f, A, m(1));
    // An address first seen long before the channel joins the site waits for no
    // sensor, and one seen since waits for A.
    set_activity(&f, &east, "10.0.0.1", m(-30), NOW);
    set_activity(&f, &east, "10.0.0.2", m(20), NOW);
    assert_eq!(targets(), [ip("10.0.0.1")]);
    collecting(&f, A, NOW);
    assert_eq!(targets(), [ip("10.0.0.1"), ip("10.0.0.2")]);
}

#[test]
fn active_query_targets_wait_for_a_sensor_until_its_last_channel_leaves() {
    let (f, _, east) = channel_setup();
    query(&f, &east);
    remove_a(&f);
    collecting(&f, B, NOW);
    collecting(&f, A, m(1));
    set_activity(&f, &east, "10.0.0.1", m(10), NOW);
    set_activity(&f, &east, "10.0.0.2", m(40), NOW);
    take_out(&f, &east);
    let targets = || {
        f.store
            .dai_active_query_targets(CUSTOMER, &east, NOW, 10)
            .unwrap()
    };
    // The address first seen while the channel was in the site still waits for
    // A, and the one first seen after it left waits for no sensor.
    assert_eq!(targets(), [ip("10.0.0.2")]);
    collecting(&f, A, NOW);
    assert_eq!(targets(), [ip("10.0.0.1"), ip("10.0.0.2")]);
}

// ---- Items by sensor and by channel ----

const PORT: &str = "0000:3b:00.0";

/// The channel of `sensor` at `port` with the tag `vlan`.
fn port(sensor: &str, port: &str, vlan: Option<u16>) -> ChannelMember {
    ChannelMember {
        sensor: sensor.to_string(),
        input_port: port.to_string(),
        channel_vlan: vlan,
    }
}

/// Returns the answer of [`CUSTOMER`] to `item`.
pub(super) fn outcome(
    f: &Fixture,
    item: DaiResolveItem,
) -> Result<DaiResolveAnswer, DaiResolveItemError> {
    f.store
        .dai_resolve(CUSTOMER, &[item], crate::DaiResolveOptions::default(), NOW)
        .unwrap()
        .remove(0)
}

/// Asserts that `item` is resolved at `site`, or refused with the error, with
/// device identification on and off.
fn assert_site(f: &Fixture, item: &DaiResolveItem, site: Result<&str, DaiResolveItemError>) {
    let site = site.map(ToString::to_string);
    for is_on in [true, false] {
        switch(f, is_on);
        let found = outcome(f, item.clone()).map(|answer| answer.site);
        assert_eq!(found, site, "{item:?}, on: {is_on}");
    }
}

/// Channel items at times and over windows around the time the channel joins the
/// second site, 12:05, and leaves it, 12:35.
#[test]
fn a_channel_of_an_item_gives_the_site_it_had() {
    let (f, default, east) = channel_setup();
    take_out(&f, &east);
    let ambiguous = Err(DaiResolveItemError::SiteAmbiguous);
    let (default, east) = (Ok(default.as_str()), Ok(east.as_str()));
    for (from, to, listed, unlisted) in [
        (m(5) - 1, m(5) - 1, &default, &default),
        (m(5), m(5), &east, &default),
        (m(5) + 1, m(5) + 1, &east, &default),
        (m(35) - 1, m(35) - 1, &east, &default),
        (m(35), m(35), &default, &default),
        (m(0), m(5) - 1, &default, &default),
        (m(0), m(5), &ambiguous, &default),
        (m(5), m(35) - 1, &east, &default),
        (m(20), m(35), &ambiguous, &default),
        (m(35), m(40), &default, &default),
        // It is at one site at both ends, and at another in between.
        (m(0), m(40), &ambiguous, &default),
    ] {
        let item = window(None, "10.0.0.1", from, to);
        assert_site(
            &f,
            &with_channels(item.clone(), &[channel(A)]),
            listed.clone(),
        );
        assert_site(
            &f,
            &with_channels(item.clone(), &[port(A, PORT, None)]),
            unlisted.clone(),
        );
        // The sensor is in its own site and in that of the channel.
        let of_sensor = if from < m(35) && to >= m(5) {
            &ambiguous
        } else {
            &default
        };
        assert_site(&f, &with_sensors(item.clone(), &[A]), of_sensor.clone());
        assert_site(&f, &with_sensors(item, &[B]), default.clone());
    }
}

#[test]
fn a_channel_of_an_item_matches_a_listed_one_exactly() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // Only for an internal address can a name be an endpoint id.
    super::disabled_tests::internal(&f, CUSTOMER);
    let [uuid, unknown] = [77, 78].map(|n| Uuid::from_u128(n).to_string());
    let create = |name: &str, sensors: &[String], channels: &[ChannelMember]| {
        f.dai()
            .create_site(CUSTOMER, name, sensors, channels, &m(-10))
            .unwrap()
    };
    let east = create("east", &[A.to_string()], &[port(A, PORT, Some(3))]);
    let west = create("west", &[], &[port(A, PORT, None)]);
    f.put(
        super::super::super::super::DAI_SENSOR_SITE_HISTORY,
        &sensor_site_key(&uuid, m(-10), CUSTOMER),
        &sensor_only(&west),
    );
    let update = DaiSiteUpdate {
        channels: Some(&[port(A, PORT, Some(4))]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, &default, &update, &m(-10))
        .unwrap();
    let ambiguous = || Err(DaiResolveItemError::SiteAmbiguous);
    let check = |channels: &[ChannelMember], site: Result<&str, DaiResolveItemError>| {
        assert_site(
            &f,
            &with_channels(at(None, "10.0.0.1", m(2)), channels),
            site,
        );
    };
    let tagged = |vlan| port(A, PORT, Some(vlan));
    // Listed in the sensor's own site, in the default one, in a third one, and
    // not listed.
    check(&[tagged(3)], Ok(&east));
    check(&[tagged(4)], Ok(&default));
    check(&[port(A, PORT, None)], Ok(&west));
    for channel in [tagged(5), port(A, "eth1", None), port(A, "", None)] {
        check(&[channel], Ok(&east));
    }
    // Sensors without history, also one whose name is an endpoint id among the
    // sensors, and one with history whose name is a UUID.
    for sensor in [B, "unknown.example", &unknown] {
        check(&[port(sensor, PORT, None)], Ok(&default));
    }
    let as_endpoint = with_sensors(at(None, "10.0.0.1", m(2)), &[&unknown]);
    assert_site(&f, &as_endpoint, Err(DaiResolveItemError::NoSite));
    check(&[port(&uuid, PORT, None)], Ok(&west));
    // Several channels.
    check(&[tagged(3), tagged(5), port(A, "", None)], Ok(&east));
    check(&[tagged(4), port(B, PORT, None)], Ok(&default));
    check(&[tagged(3), tagged(4)], ambiguous());
    check(&[tagged(5), port(A, PORT, None)], ambiguous());
}

#[test]
fn a_listed_channel_in_the_own_site_of_a_sensor_adds_none() {
    let (f, default, _) = channel_setup();
    let update = DaiSiteUpdate {
        channels: Some(&[port(B, PORT, None)]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, &default, &update, &m(2))
        .unwrap();
    for item in [
        at(None, "10.0.0.1", m(20)),
        window(None, "10.0.0.1", m(0), m(20)),
    ] {
        assert_site(&f, &with_sensors(item.clone(), &[B]), Ok(&default));
        let both = with_sensors(item, &[B, A]);
        assert_site(&f, &both, Err(DaiResolveItemError::SiteAmbiguous));
    }
}

#[test]
fn a_channel_without_a_site_gives_none() {
    let f = setup();
    // The other customer has no site, but history from 12:02 on.
    f.put(
        super::super::super::super::DAI_SENSOR_SITE_HISTORY,
        &sensor_site_key(D, m(2), OTHER),
        &sensor_only("pastsite"),
    );
    let resolve = |item: DaiResolveItem, channels: &[ChannelMember]| {
        f.store
            .dai_resolve(
                OTHER,
                &[with_channels(item, channels)],
                crate::DaiResolveOptions::default(),
                NOW,
            )
            .unwrap()
            .remove(0)
            .map(|answer| answer.site)
    };
    let (of_d, unknown) = (port(D, PORT, None), port("unknown.example", PORT, None));
    let none = Err(DaiResolveItemError::NoSite);
    assert_eq!(
        resolve(at(None, "10.0.0.1", m(2)), std::slice::from_ref(&of_d)),
        Ok("pastsite".to_string())
    );
    for (item, channels) in [
        (at(None, "10.0.0.1", m(1)), vec![of_d.clone()]),
        // A later assignment does not fill in for the start.
        (window(None, "10.0.0.1", m(1), m(3)), vec![of_d.clone()]),
        (at(None, "10.0.0.1", m(2)), vec![of_d, unknown]),
    ] {
        assert_eq!(resolve(item, &channels), none);
    }
}

#[test]
fn two_channels_of_a_sensor_name_the_hosts_of_their_sites() {
    let (f, default, east) = channel_setup();
    let update = DaiSiteUpdate {
        sensors: Some(&[B.to_string()]),
        ..DaiSiteUpdate::default()
    };
    f.dai()
        .update_site(CUSTOMER, &east, &update, &m(2))
        .unwrap();
    super::disabled_tests::internal(&f, CUSTOMER);
    f.applied(A, &long_ack(m(10), "10.0.0.1", 1));
    f.applied(B, &long_ack(m(10), "10.0.0.1", 2));
    let resolve = |addr: &str, vlan| {
        let item = at(None, addr, m(20));
        outcome(&f, with_channels(item, &[port(A, PORT, vlan)])).unwrap()
    };
    for (vlan, site, n) in [(None, &default, 1), (Some(210), &east, 2)] {
        switch(&f, true);
        let found = resolve("10.0.0.1", vlan);
        assert_eq!((&found.site, found.devices), (site, vec![f.owner(n)]));
        let without_device = resolve("10.0.0.2", vlan);
        assert_eq!(without_device.subject, format!("ip:{site}/10.0.0.2"));
        switch(&f, false);
        let found = resolve("10.0.0.1", vlan);
        assert_eq!(found.subject, format!("ip:{site}/10.0.0.1"));
        assert_eq!((&found.site, found.devices), (site, Vec::new()));
        assert_eq!(resolve("10.0.0.2", vlan), without_device);
    }
}

#[test]
fn an_item_gives_at_most_one_of_a_site_sensors_and_channels() {
    let (f, default, east) = channel_setup();
    let mut items = Vec::new();
    let mut expected = Vec::new();
    for has_site in [false, true] {
        for has_sensors in [false, true] {
            for has_channels in [false, true] {
                let mut item = at(has_site.then_some(&*east), "10.0.0.1", m(20));
                if has_sensors {
                    item = with_sensors(item, &[B]);
                }
                if has_channels {
                    item = with_channels(item, &[channel(A)]);
                }
                items.push(item);
                expected.push(match (has_site, has_sensors, has_channels) {
                    (false, false, false) => Err(DaiResolveItemError::SiteRequired),
                    (true, false, false) | (false, false, true) => Ok(east.clone()),
                    (false, true, false) => Ok(default.clone()),
                    _ => Err(DaiResolveItemError::SiteAndSensors),
                });
            }
        }
    }
    for is_on in [true, false] {
        switch(&f, is_on);
        let answers: Vec<_> = f
            .store
            .dai_resolve(CUSTOMER, &items, crate::DaiResolveOptions::default(), NOW)
            .unwrap()
            .into_iter()
            .map(|answer| answer.map(|answer| answer.site))
            .collect();
        assert_eq!(answers, expected);
    }
}
