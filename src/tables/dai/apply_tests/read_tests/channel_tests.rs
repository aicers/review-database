//! Tests of the reads that ask which sensors belong to a site, with sensors
//! whose channels are in other sites.

use super::*;
use crate::ChannelMember;

fn channel(sensor: &str) -> ChannelMember {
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
fn the_sensors_of_an_item_stand_for_their_own_sites() {
    let (f, default, _) = channel_setup();
    for item in [
        at(None, "10.0.0.1", m(20)),
        window(None, "10.0.0.1", m(0), m(20)),
    ] {
        assert_eq!(answer(&f, with_sensors(item, &[A])).site, default);
    }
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

#[test]
fn a_sensor_only_a_channel_names_belongs_to_the_site_of_the_channel() {
    let (f, default, east) = channel_setup();
    collecting(&f, A, m(1));
    collecting(&f, B, m(50));
    // A's node goes, so nothing but the channel names it.
    let nodes = f.store.node_map();
    let node = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| crate::sensor_name(node).as_deref() == Some(A))
        .unwrap();
    nodes.remove(node.id).unwrap();
    let cause =
        |site: &str| compared_cause(&f, at(Some(site), "10.0.0.1", m(20))).map(|cause| cause.0);
    assert_eq!(cause(&east).as_deref(), Some(A));
    assert_eq!(cause(&default), None);
}

#[test]
fn active_query_targets_wait_for_the_sensors_of_the_channels() {
    let (f, _, east) = channel_setup();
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
            &east,
            0,
            &["10.0.0.0/16".parse().unwrap()],
            &[],
            20,
        )
        .unwrap();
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
