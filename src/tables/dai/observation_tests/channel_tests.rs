//! Tests of storing observations that name a channel: what is kept apart, the
//! site each is stored at, the address activity, summaries, folding, expiry and
//! deletion.

use super::*;
use crate::ChannelMember;

/// The input ports of the channels.
const P0: &str = "0000:3b:00.0";
const P1: &str = "0000:3b:00.1";

/// What tells rows of one kind and identifier apart: the slot and the channel.
type Place = (i64, Option<DaiChannel>);

/// Makes an observation of one kind that names a channel or none.
type Make<'a> = &'a dyn Fn(Option<DaiChannel>) -> DaiObservation;

/// Returns `observation` on `channel`.
fn on(channel: Option<DaiChannel>, observation: DaiObservation) -> DaiObservation {
    DaiObservation {
        channel,
        ..observation
    }
}

/// Returns no channel, an untagged one, a tagged one of its port and one of
/// another port.
fn places() -> [Option<DaiChannel>; 4] {
    [
        None,
        channel(P0, None),
        channel(P0, Some(300)),
        channel(P1, Some(300)),
    ]
}

/// Returns the channel of [`A`] on [`P0`] tagged `vlan`, as a site lists it.
fn member(vlan: u16) -> ChannelMember {
    ChannelMember {
        sensor: A.to_string(),
        input_port: P0.to_string(),
        channel_vlan: Some(vlan),
    }
}

impl Fixture {
    fn default_site(&self) -> String {
        self.store.ensure_default_site(CUSTOMER).unwrap()
    }

    /// Creates a site of [`CUSTOMER`] at `now` that lists `channels`.
    fn create_site(&self, name: &str, channels: &[ChannelMember], now: i64) -> String {
        self.dai()
            .create_site(CUSTOMER, name, &[], channels, &now)
            .unwrap()
    }

    /// Has the site `token` list just `channels`, from a write at `now`.
    fn set_channels(&self, token: &str, channels: &[ChannelMember], now: i64) {
        let update = DaiSiteUpdate {
            channels: Some(channels),
            ..DaiSiteUpdate::default()
        };
        self.dai()
            .update_site(CUSTOMER, token, &update, &now)
            .unwrap();
    }

    /// Returns the rows of `dai observations` by their slot and channel.
    fn by_place(&self) -> BTreeMap<Place, ObservationRow> {
        let rows: Vec<_> = self
            .rows(super::super::super::DAI_OBSERVATIONS)
            .into_iter()
            .map(|(key, value)| {
                let (_, _, slot, _, channel) = decode_observation_key(&key).unwrap();
                let row = super::super::super::deserialize(&value).unwrap();
                ((slot, channel), row)
            })
            .collect();
        unique(rows)
    }

    /// Returns the first and last seen times of the pending observations, by
    /// their slot and channel.
    fn pending_by_place(&self) -> BTreeMap<Place, (i64, i64)> {
        let rows: Vec<_> = self
            .rows(super::super::super::DAI_PENDING)
            .into_iter()
            .map(|(key, value)| {
                let (_, slot, _, _, channel) = decode_pending_key(&key).unwrap();
                let row: SeenRow = super::super::super::deserialize(&value).unwrap();
                ((slot, channel), (row.first_seen, row.last_seen))
            })
            .collect();
        unique(rows)
    }

    /// Returns the summary of an observation of `body` on `channel`.
    fn summary(&self, body: &DaiObservationBody, channel: Option<&DaiChannel>) -> Option<SeenRow> {
        let kind = super::super::observation::body_kind(body);
        let key = summary_key(A, kind, &identifier_hash(body).unwrap(), channel);
        let dai = self.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.summaries, &key))
            .unwrap()
    }

    /// Returns the site and the times of each address activity row, all of
    /// which are of `addr`.
    fn activity_of(&self, addr: &str) -> BTreeMap<String, (i64, i64)> {
        let rows: Vec<_> = self
            .rows(super::super::super::DAI_IP_ACTIVITY)
            .into_iter()
            .map(|(key, value)| {
                let mut reader = KeyReader::new(&key);
                assert_eq!(reader.u32().unwrap(), CUSTOMER);
                let site = reader.str().unwrap();
                assert_eq!(reader.ip().unwrap(), ip(addr));
                let row: ActivityRow = super::super::super::deserialize(&value).unwrap();
                (site, (row.first_seen, row.last_seen))
            })
            .collect();
        unique(rows)
    }
}

/// Collects `rows`, whose keys all differ.
fn unique<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
    let len = rows.len();
    let map: BTreeMap<K, V> = rows.into_iter().collect();
    assert_eq!(map.len(), len);
    map
}

#[test]
fn observations_that_differ_only_in_channel_are_stored_apart() {
    let observations: Vec<_> = (1..)
        .zip(places())
        .map(|(n, place)| on(place, dns("x", at(0) + n, at(1) + n, n.try_into().unwrap())))
        .collect();
    let expected: BTreeMap<Place, (i64, i64, u32)> = observations
        .iter()
        .map(|o| {
            (
                (at(0), o.channel.clone()),
                (o.first_seen, o.last_seen, o.count),
            )
        })
        .collect();
    for parts in [1, 2, 4] {
        let f = setup();
        f.cursors(&[A], at(0));
        let send = || {
            let mut batch = f.batch(A, Kind::DnsName, at(0), Vec::new());
            batch.part_count = u32::try_from(parts).unwrap();
            let chunks: Vec<_> = observations.chunks(observations.len() / parts).collect();
            // The last part is sent first.
            for (part, chunk) in chunks.iter().enumerate().rev() {
                batch.part = u32::try_from(part).unwrap();
                batch.observations = chunk.to_vec();
                f.store(&batch, at(6));
            }
        };
        send();
        let stored = |f: &Fixture| -> BTreeMap<Place, (i64, i64, u32)> {
            f.by_place()
                .into_iter()
                .map(|(place, row)| (place, (row.first_seen, row.last_seen, row.count)))
                .collect()
        };
        assert_eq!(stored(&f), expected, "{parts} parts");
        let pending: BTreeMap<Place, (i64, i64)> = expected
            .iter()
            .map(|(place, (first, last, _))| (place.clone(), (*first, *last)))
            .collect();
        assert_eq!(f.pending_by_place(), pending, "{parts} parts");
        assert_eq!(f.earliest(A, Kind::DnsName), Some(at(0)));

        // The same observations sent again change and enqueue nothing.
        f.clear_pending();
        send();
        assert_eq!(stored(&f), expected, "{parts} parts");
        assert_eq!(f.pending_by_place(), BTreeMap::new(), "{parts} parts");

        // A wider one on one channel widens and enqueues that row alone.
        let tagged = channel(P0, Some(300));
        f.stored(
            &f.batch(
                A,
                Kind::DnsName,
                at(0),
                vec![on(tagged.clone(), dns("x", at(0), at(4), 9))],
            ),
            at(6),
        );
        let place = (at(0), tagged);
        let mut widened = expected.clone();
        widened.insert(place.clone(), (at(0), at(4), 9));
        assert_eq!(stored(&f), widened, "{parts} parts");
        assert_eq!(
            f.pending_by_place(),
            BTreeMap::from([(place, (at(0), at(4)))])
        );
    }
}

#[test]
fn each_observation_is_stored_at_the_site_of_its_channel() {
    let f = setup();
    f.cursors(&[A], at(0));
    let default = f.default_site();
    // The sensor in one site, two channels in another, one in a third and one
    // listed in the default site.
    let write = at(-10);
    let sensor_site = f
        .dai()
        .create_site(CUSTOMER, "sensor", &[A.to_string()], &[], &write)
        .unwrap();
    let east = f.create_site("east", &[member(100), member(101)], write);
    let west = f.create_site("west", &[member(200)], write);
    f.set_channels(&default, &[member(300)], write);
    let expected = [
        // Without a channel, also if the sensor has listed ones.
        (None, &sensor_site),
        (channel(P0, Some(100)), &east),
        (channel(P0, Some(101)), &east),
        (channel(P0, Some(200)), &west),
        (channel(P0, Some(300)), &default),
        // Not listed: the port and the tag must both match.
        (channel(P0, None), &sensor_site),
        (channel(P0, Some(400)), &sensor_site),
        (channel(P1, Some(100)), &sensor_site),
    ];
    let arp = |place| {
        on(
            place,
            DaiObservation {
                first_seen: at(1),
                last_seen: at(1),
                count: 1,
                body: DaiObservationBody::ArpPair {
                    mac: [2, 0, 0, 0, 0, 1],
                    ip: ip("10.0.0.1"),
                    vlan: None,
                    gratuitous: false,
                },
                channel: None,
            },
        )
    };
    let make: [(Kind, Make<'_>); 4] = [
        (Kind::DhcpLease, &|place| on(place, lease(at(1), None))),
        (Kind::ArpPair, &arp),
        (Kind::Kerberos, &|place| on(place, kerberos(at(1), at(1)))),
        (Kind::IpActivity, &|place| {
            on(place, activity("10.0.0.9", at(1), at(1)))
        }),
    ];
    for (kind, observation) in make {
        let observations = expected
            .iter()
            .map(|(place, _)| observation(place.clone()))
            .collect();
        f.stored(&f.batch(A, kind, at(0), observations), at(6));
        let rows = f
            .rows(super::super::super::DAI_OBSERVATIONS)
            .into_iter()
            .filter_map(|(key, value)| {
                let (_, of, _, _, channel) = decode_observation_key(&key).unwrap();
                let row: ObservationRow = super::super::super::deserialize(&value).unwrap();
                (of == kind).then_some((channel, row.site))
            })
            .collect();
        let expected = expected
            .iter()
            .map(|(place, site)| (place.clone(), (*site).clone()))
            .collect();
        assert_eq!(unique(rows), unique(expected), "{kind:?}");
    }
}

#[test]
fn address_activity_is_recorded_at_the_site_of_each_channel() {
    let f = setup();
    f.cursors(&[A], at(0));
    let default = f.default_site();
    let east = f.create_site("east", &[member(100), member(101)], at(-10));
    let west = f.create_site("west", &[member(200)], at(-10));
    let seen = |vlan: Option<u16>, first, last| {
        on(
            vlan.and_then(|vlan| channel(P0, Some(vlan))),
            activity("10.0.0.9", first, last),
        )
    };
    let observations = vec![
        seen(None, at(1), at(1)),
        seen(Some(100), at(2), at(2)),
        seen(Some(101), at(3), at(4)),
        seen(Some(200), at(0), at(2)),
    ];
    f.stored(
        &f.batch(A, Kind::IpActivity, at(0), observations.clone()),
        at(6),
    );
    let expected = BTreeMap::from([
        (default, (at(1), at(1))),
        (east, (at(2), at(4))),
        (west, (at(0), at(2))),
    ]);
    assert_eq!(f.activity_of("10.0.0.9"), expected);
    drop(f);
    // So it is for a slot that goes to the summaries only.
    let f = setup();
    f.cursors(&[A], at(0));
    let default = f.default_site();
    let east = f.create_site("east", &[member(100), member(101)], at(-10));
    f.stored(
        &f.batch(A, Kind::IpActivity, at(0), observations),
        at(0) + 8 * DAY,
    );
    assert_eq!(
        f.activity_of("10.0.0.9"),
        BTreeMap::from([(default, (at(0), at(2))), (east, (at(2), at(4)))])
    );
}

#[test]
fn an_observation_gets_the_site_its_channel_had_at_the_slot_start() {
    let f = setup();
    f.cursors(&[A], at(-10));
    let default = f.default_site();
    // Listed from 12:05, moved from 12:15, removed from 12:25.
    let east = f.create_site("east", &[member(100)], at(2));
    let west = f.create_site("west", &[], at(2));
    f.set_channels(&west, &[member(100)], at(11));
    f.set_channels(&west, &[], at(20));
    let slots = [
        (0, &default),
        (5, &east),
        (10, &east),
        (15, &west),
        (20, &west),
        (25, &default),
    ];
    // All arrive after the last change, the latest first.
    for (minute, _) in slots.iter().rev() {
        let slot = at(*minute);
        let last = slot + 5 * MINUTE - 1;
        f.stored(
            &f.batch(
                A,
                Kind::DnsName,
                slot,
                vec![
                    on(channel(P0, Some(100)), dns("x", slot, last, 1)),
                    dns("x", slot, last, 1),
                ],
            ),
            at(60),
        );
    }
    let sites: BTreeMap<Place, String> = f
        .by_place()
        .into_iter()
        .map(|(place, row)| (place, row.site))
        .collect();
    let expected = slots
        .iter()
        .flat_map(|(minute, site)| {
            [
                ((at(*minute), channel(P0, Some(100))), (*site).clone()),
                ((at(*minute), None), default.clone()),
            ]
        })
        .collect();
    assert_eq!(sites, expected);
}

/// A store whose site a write of the customer changes before it commits is
/// checked again, and stores under the new configuration epoch only.
#[test]
fn a_store_racing_a_channel_assignment_conflicts_with_it() {
    let f = setup();
    f.cursors(&[A], at(0));
    f.default_site();
    let batch = f.batch(
        A,
        Kind::DnsName,
        at(5),
        vec![on(channel(P0, Some(100)), dns("x", at(6), at(6), 1))],
    );
    set_before_commit_hook(Box::new(move |db| {
        Dai::open(db)
            .unwrap()
            .create_site(CUSTOMER, "east", &[], &[member(100)], &at(2))
            .unwrap();
    }));
    assert!(matches!(
        f.store(&batch, at(11)),
        DaiStoreOutcome::Resync { .. }
    ));
    assert_eq!(f.by_place(), BTreeMap::new());
    let batch = DaiObservationBatch {
        config_epoch: f.store.dai_sensor_config_epoch(A).unwrap(),
        ..batch
    };
    f.stored(&batch, at(11));
    let east = f
        .store
        .dai_sites(CUSTOMER)
        .unwrap()
        .into_iter()
        .find(|site| site.name == "east")
        .unwrap();
    let rows = f.by_place();
    assert_eq!(rows[&(at(5), channel(P0, Some(100)))].site, east.token);
}

/// The channels a slot's rows are folded for: seen times that must not mix.
fn folded() -> [(Option<DaiChannel>, i64, i64); 3] {
    [
        (None, at(1), at(2)),
        (channel(P0, None), at(2), at(3)),
        (channel(P0, Some(300)), at(3), at(4)),
    ]
}

#[test]
fn retention_folds_each_channel_into_its_own_summary() {
    let f = setup();
    f.cursors(&[A], at(0));
    let body = dns("x", 0, 0, 0).body;
    for slot in [0, 5] {
        let observations = folded()
            .into_iter()
            .map(|(place, first, last)| {
                let shift = slot * MINUTE;
                on(place, dns("x", first + shift, last + shift, 1))
            })
            .collect();
        f.stored(
            &f.batch(A, Kind::DnsName, at(slot), observations),
            at(slot + 6),
        );
    }
    f.store
        .dai()
        .apply_whole_retention(at(5) + 8 * DAY)
        .unwrap();
    assert_eq!(f.by_place(), BTreeMap::new());
    assert_eq!(f.summaries().len(), 3);
    for (place, first, last) in folded() {
        let summary = f.summary(&body, place.as_ref()).unwrap();
        assert_eq!(
            (summary.first_seen, summary.last_seen),
            (first, last + 5 * MINUTE),
            "{place:?}"
        );
    }
    // The pending rows stay, one per slot and channel.
    assert_eq!(f.pending_by_place().len(), 6);
}

#[test]
fn an_old_slot_widens_the_summary_of_each_channel_alone() {
    let old = at(0) + 8 * DAY;
    // With and without per-slot rows that retention has not folded yet.
    for unfolded in [false, true] {
        let f = setup();
        f.cursors(&[A], at(0));
        let hostnames = [Some("none"), Some("untagged"), None];
        if unfolded {
            let observations = folded()
                .into_iter()
                .zip(hostnames)
                .map(|((place, ..), hostname)| on(place, lease(at(1), hostname)))
                .collect();
            f.stored(&f.batch(A, Kind::DhcpLease, at(0), observations), at(6));
            f.clear_pending();
        }
        // Sent without a hostname on two channels.
        let observations = folded()
            .into_iter()
            .skip(1)
            .map(|(place, ..)| on(place, lease(at(1), None)))
            .collect();
        f.stored(&f.batch(A, Kind::DhcpLease, at(0), observations), old);
        let body = lease_body(at(1), None);
        let summaries =
            folded().map(|(place, ..)| f.summary(&body, place.as_ref()).map(|row| row.body));
        let left: Vec<Place> = f.by_place().into_keys().collect();
        if unfolded {
            // Each summary took over the hostname of its own channel, and the
            // row of the channel not sent again waits for retention.
            assert_eq!(
                summaries,
                [
                    None,
                    Some(lease_body(at(1), Some("untagged"))),
                    Some(lease_body(at(1), None))
                ]
            );
            assert_eq!(left, [(at(0), None)]);
            // Nothing changed, so nothing is enqueued.
            assert_eq!(f.pending_by_place(), BTreeMap::new());
        } else {
            assert_eq!(summaries, [None, Some(body.clone()), Some(body)]);
            assert_eq!(left, []);
            assert_eq!(f.pending_by_place().len(), 2);
        }
    }

    // The times of the channels do not mix.
    let f = setup();
    f.cursors(&[A], at(0));
    let observations = folded()
        .into_iter()
        .map(|(place, first, last)| on(place, dns("x", first, last, 1)))
        .collect();
    f.stored(&f.batch(A, Kind::DnsName, at(0), observations), old);
    for (place, first, last) in folded() {
        let row = f.summary(&dns("x", 0, 0, 0).body, place.as_ref()).unwrap();
        assert_eq!((row.first_seen, row.last_seen), (first, last));
        assert_eq!(f.pending_by_place()[&(at(0), place)], (first, last));
    }
}

#[test]
fn a_long_input_port_is_filtered_and_counted() {
    let f = setup();
    f.cursors(&[A], at(0));
    let observations = vec![
        on(channel(&"p".repeat(512), None), dns("x", at(1), at(1), 1)),
        on(channel(&"p".repeat(513), None), dns("x", at(1), at(1), 1)),
        // 171 characters of 3 bytes each.
        on(channel(&"포".repeat(171), None), dns("x", at(1), at(1), 1)),
        dns("x", at(1), at(1), 1),
    ];
    f.stored(&f.batch(A, Kind::DnsName, at(0), observations), at(6));
    assert_eq!(
        f.by_place().into_keys().collect::<Vec<_>>(),
        [(at(0), None), (at(0), channel(&"p".repeat(512), None))]
    );
    assert_eq!(
        f.counter(CUSTOMER, DaiCounterKind::FilteredAtReceipt, at(6)),
        2
    );
}

#[test]
fn pending_rows_with_channels_expire_and_go_with_the_customer() {
    let f = setup();
    f.cursors(&[A], at(0));
    let recent = at(0) + 10 * DAY;
    let send = |slot| {
        let observations = places()
            .into_iter()
            .map(|place| on(place, dns("x", slot, slot, 1)))
            .collect();
        f.stored(
            &f.batch(A, Kind::DnsName, slot, observations),
            slot + 6 * MINUTE,
        );
    };
    send(at(0));
    send(recent);
    assert_eq!(f.pending_by_place().len(), 8);
    let now = at(0) + 31 * DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    assert_eq!(
        f.pending_by_place().into_keys().collect::<Vec<_>>(),
        places().map(|place| (recent, place))
    );
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied, now), 4);
    assert_eq!(f.earliest(A, Kind::DnsName), Some(recent));

    f.store
        .delete_dai_customer(CUSTOMER, &[A.to_string()])
        .unwrap();
    assert_eq!(sensor_rows(&f, A), []);
}
