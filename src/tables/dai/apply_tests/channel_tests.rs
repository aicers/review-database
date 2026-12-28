//! Tests of applying observations that name a channel: the site each applies
//! at, the merge of those of one site, and that the result does not depend on
//! how a slot is split over calls.

use review_protocol::types::{DaiAccountSource, DaiAcctStatus};

use super::super::account::{AccountRow, LogonRow, decode_account_key, decode_logon_key};
use super::arp_tests::arp;
use super::kind_tests::{dhcpv6, observed_bodies};
use super::radius_tests::radius;
use super::*;
use crate::ChannelMember;

/// The input ports of the channels.
const P0: &str = "0000:3b:00.0";
const P1: &str = "0000:3b:00.1";
const X: &str = "10.0.0.1";

/// Returns the channel of `input_port` and `channel_vlan`.
#[allow(clippy::unnecessary_wraps)] // An observation holds an optional channel.
fn channel(input_port: &str, channel_vlan: Option<u16>) -> Option<DaiChannel> {
    Some(DaiChannel {
        input_port: input_port.to_string(),
        channel_vlan,
    })
}

/// Returns the channel of [`P0`] tagged `vlan`.
fn tagged(vlan: u16) -> Option<DaiChannel> {
    channel(P0, Some(vlan))
}

/// Returns the untagged channel of `input_port`.
fn untagged(input_port: &str) -> Option<DaiChannel> {
    channel(input_port, None)
}

/// Returns the channel [`tagged`] gives, of [`A`], as a site lists it.
fn member(vlan: u16) -> ChannelMember {
    ChannelMember {
        sensor: A.to_string(),
        input_port: P0.to_string(),
        channel_vlan: Some(vlan),
    }
}

/// An observation to queue: its channel, body, and first and last seen times.
type Seen = (Option<DaiChannel>, DaiObservationBody, i64, i64);

impl Fixture {
    /// Queues an observation of [`A`] that names `channel` in the slot holding
    /// `first`.
    fn enqueue_on(
        &self,
        channel: Option<&DaiChannel>,
        body: &DaiObservationBody,
        first: i64,
        last: i64,
    ) {
        let slot = slot_floor(first).unwrap();
        enqueue_channel_in(&self.dai(), A, slot, channel, body, first, last);
    }

    /// Queues an O1 of [`A`] that names `channel`.
    fn lease_on(&self, channel: Option<&DaiChannel>, lease: &Lease) {
        self.enqueue_on(channel, &lease.body(), lease.time, lease.time);
    }

    /// Creates a site of [`CUSTOMER`] at `now` that lists `channels`.
    fn channel_site(&self, name: &str, channels: &[ChannelMember], now: i64) -> String {
        self.dai()
            .create_site(CUSTOMER, name, &[], channels, &now)
            .unwrap()
    }

    /// Has the site `token` list just `channels`, from a write at `now`.
    fn set_site_channels(&self, token: &str, channels: &[ChannelMember], now: i64) {
        let update = DaiSiteUpdate {
            channels: Some(channels),
            ..DaiSiteUpdate::default()
        };
        self.dai()
            .update_site(CUSTOMER, token, &update, &now)
            .unwrap();
    }

    /// Returns the site, IP and kind of each evidence row, in key order.
    fn evidence_sites(&self) -> Vec<(String, IpAddr, Kind)> {
        self.rows(super::super::super::DAI_EVIDENCE)
            .into_iter()
            .map(|(key, _)| {
                let key = decode_evidence_key(&key).unwrap();
                (key.site, key.ip, key.kind)
            })
            .collect()
    }

    /// Returns what the applied observations of [`CUSTOMER`] derived, as text in
    /// which a device goes by its identifiers and an account by its name.
    fn derived(&self) -> Vec<String> {
        fn text<T: serde::de::DeserializeOwned + std::fmt::Debug>(value: &[u8]) -> String {
            format!(
                "{:?}",
                super::super::super::deserialize::<T>(value).unwrap()
            )
        }
        type Text = fn(&[u8]) -> String;
        let mut rows = Vec::new();
        for (site, ip, start, row) in self.binding_rows(CUSTOMER) {
            rows.push(format!("binding {site} {ip} {start} {row:?}"));
        }
        for (key, value) in self.rows_of(super::super::super::DAI_EVIDENCE, CUSTOMER) {
            let key = decode_evidence_key(&key).unwrap();
            rows.push(format!(
                "evidence {} {} {} {:?} {:?} {}",
                key.site,
                key.ip,
                key.last_seen,
                key.kind,
                key.hash,
                text::<EvidenceRow>(&value)
            ));
        }
        for (key, value) in self.rows_of(super::super::super::DAI_LOGONS, CUSTOMER) {
            let (_, key) = decode_logon_key(&key).unwrap();
            rows.push(format!(
                "logon {} {} {} {} {} {}",
                key.account,
                key.date,
                key.source,
                key.target,
                key.protocol,
                text::<LogonRow>(&value)
            ));
        }
        let texts: [(&str, Text); 7] = [
            (super::super::super::DAI_DEVICES, text::<DeviceRow>),
            (
                super::super::super::DAI_DEVICE_IDENTIFIERS,
                text::<IdentifierRow>,
            ),
            (super::super::super::DAI_IP_STATE, text::<OrderKey>),
            (super::super::super::DAI_SERVICES, text::<ServiceRow>),
            (super::super::super::DAI_SOFTWARE_STRINGS, text::<SeenTimes>),
            (super::super::super::DAI_DEVICE_CHANGES, text::<ChangeEntry>),
            (super::super::super::DAI_ACCOUNTS, text::<AccountRow>),
        ];
        for (family, text) in texts {
            for (_, value) in self.rows_of(family, CUSTOMER) {
                rows.push(format!("{family} {}", text(&value)));
            }
        }
        for family in [
            super::super::super::DAI_DHCP_FINGERPRINTS,
            super::super::super::DAI_DEVICE_ATTRIBUTES,
            super::super::super::DAI_ACCOUNT_EVIDENCE,
            super::super::super::DAI_ACCOUNT_DEVICES,
            super::super::super::DAI_ARP_MACS,
            super::super::super::DAI_ARP_IPS,
            super::super::super::DAI_COUNTERS,
        ] {
            rows.push(format!("{family} {}", self.rows_of(family, CUSTOMER).len()));
        }

        let mut names = Vec::new();
        for (device, row) in self.devices() {
            let ids: Vec<_> = row.identifiers.iter().map(|id| id.value.clone()).collect();
            assert!(!ids.is_empty(), "{row:?}");
            names.push((device, format!("<{}>", ids.join(","))));
        }
        for (key, value) in self.rows_of(super::super::super::DAI_ACCOUNTS, CUSTOMER) {
            let row: AccountRow = super::super::super::deserialize(&value).unwrap();
            names.push((
                decode_account_key(&key).unwrap().1,
                format!("<{}>", row.name),
            ));
        }
        for row in &mut rows {
            for (id, name) in &names {
                *row = row.replace(&id.to_string(), name);
            }
        }
        rows.sort_unstable();
        rows
    }
}

#[test]
fn channels_of_two_sites_bind_one_address_apart() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f.channel_site("east", &[member(100)], m(-10));
    let west = f.channel_site("west", &[member(200)], m(-10));
    let at_site = |site: &str| -> Vec<(i64, Option<i64>, Uuid)> {
        f.bindings()
            .into_iter()
            .filter(|bound| bound.0 == site && bound.1 == ip(X))
            .map(|(_, _, start, end, _, device)| (start, end, device))
            .collect()
    };
    let long = |time, n| Lease {
        secs: Some(86_400),
        ..Lease::ack(time, X, n)
    };
    // One slot, one address, two MACs.
    f.lease_on(tagged(100).as_ref(), &long(t(10), 1));
    f.lease_on(tagged(200).as_ref(), &long(t(20), 2));
    assert_eq!(f.apply(A, NOON), None);
    assert_ne!(f.owner(1), f.owner(2));
    assert_eq!(at_site(&east), [(t(10), None, f.owner(1))]);
    assert_eq!(at_site(&west), [(t(20), None, f.owner(2))]);
    assert_eq!(f.bindings().len(), 2);
    let east_row = f.binding(X, t(10));

    // What ends or replaces the binding of one leaves that of the other.
    f.lease_on(tagged(200).as_ref(), &Lease::release(t(30), X, 2));
    f.lease_on(tagged(200).as_ref(), &long(t(40), 3));
    f.apply(A, NOON);
    assert_eq!(at_site(&east), [(t(10), None, f.owner(1))]);
    assert_eq!(f.binding(X, t(10)), east_row);
    assert_eq!(
        at_site(&west),
        [(t(20), Some(t(30)), f.owner(2)), (t(40), None, f.owner(3))]
    );
    // Nor does a late one, which has the other site derived again.
    f.lease_on(tagged(200).as_ref(), &long(t(5), 4));
    f.apply(A, NOON);
    assert_eq!(f.binding(X, t(10)), east_row);
    assert_eq!(at_site(&west).len(), 3);
}

/// One observation per kind of evidence, of MAC or account of its own.
fn evidence_bodies() -> Vec<(DaiObservationBody, i64, i64)> {
    vec![
        (Lease::ack(t(10), X, 1).body(), t(10), t(10)),
        (arp(2, "10.0.0.2"), t(20), t(30)),
        (verified("10.0.0.3", "HOST1$"), t(40), t(50)),
    ]
}

#[test]
fn each_observation_applies_at_the_site_of_its_channel() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let sensor_site = f
        .dai()
        .create_site(CUSTOMER, "sensor", &[A.to_string()], &[], &m(-10))
        .unwrap();
    let east = f.channel_site("east", &[member(100)], m(-10));
    f.set_site_channels(&default, &[member(300)], m(-10));
    for (body, first, last) in evidence_bodies() {
        for channel in [
            None,
            tagged(100),
            tagged(300),
            // Not listed.
            tagged(400),
            untagged(P0),
            untagged(P1),
        ] {
            f.enqueue_on(channel.as_ref(), &body, first, last);
        }
    }
    assert_eq!(f.count(super::super::super::DAI_PENDING), 18);
    assert_eq!(f.apply(A, NOON), None);
    let mut expected: Vec<_> = [&default, &sensor_site, &east]
        .into_iter()
        .flat_map(|site| {
            [
                (site.clone(), ip(X), Kind::DhcpLease),
                (site.clone(), ip("10.0.0.2"), Kind::ArpPair),
                (site.clone(), ip("10.0.0.3"), Kind::Kerberos),
            ]
        })
        .collect();
    expected.sort_unstable_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    assert_eq!(f.evidence_sites(), expected);
    let mut bound: Vec<_> = f.bindings().into_iter().map(|b| (b.0, b.1)).collect();
    bound.dedup();
    assert_eq!(bound.len(), 6);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied), 0);
}

/// Two channels of one site give what two sensors of the site give.
#[test]
fn channels_of_one_site_merge_as_sensors_of_one_site_do() {
    // The second sees each observation other than an O1 later, and fills other
    // values.
    let bodies = |hostname, secs, external_client| {
        [
            Lease {
                hostname,
                secs,
                ..Lease::ack(t(10), X, 1)
            }
            .body(),
            arp(2, "10.0.0.2"),
            verified(X, "HOST1$"),
            ntlm(X),
            dns("name.example", X),
            software(X, "SSH-2.0-OpenSSH_9.6"),
            DaiObservationBody::Service {
                server_ip: ip(X),
                port: 22,
                proto: 6,
                external_client,
            },
        ]
    };
    let first = bodies(None, Some(600), false);
    let second = bodies(Some("laptop"), Some(600), true);
    let times = |body: &DaiObservationBody, shift: i64| match body {
        DaiObservationBody::DhcpLease { time, .. } => (*time, *time),
        _ => (t(20 + shift), t(30 + shift)),
    };
    // A binding of the address from the slot before.
    let bound = || {
        let f = setup();
        let default = f.store.ensure_default_site(CUSTOMER).unwrap();
        f.applied(A, &Lease::ack(m(-1), X, 1));
        (f, default)
    };
    let derived = |f: &Fixture, default: &str| -> Vec<String> {
        f.derived()
            .into_iter()
            .map(|row| row.replace(default, "<default>").replace(B, A))
            .collect()
    };
    let places = [
        ([None, tagged(400)], vec![]),
        ([untagged(P0), tagged(400)], vec![]),
        ([tagged(100), tagged(200)], vec![member(100), member(200)]),
        ([None, tagged(100)], vec![member(100)]),
    ];
    for (first, second) in first.iter().zip(&second) {
        let kind = super::super::observation::body_kind(first);
        let (f, default) = bound();
        for (sensor, body, shift) in [(A, first, 0), (B, second, 5)] {
            let (from, to) = times(body, shift);
            f.observed(sensor, body, from, to);
        }
        let expected = derived(&f, &default);
        let evidence = f.evidence().len();
        let actual_bindings = f.bindings().len();
        drop(f);
        for (places, listed) in &places {
            let (f, default) = bound();
            // Two of them listed in one site, or following their sensor to it.
            f.set_site_channels(&default, listed, m(-10));
            for (place, body, shift) in [(&places[0], first, 0), (&places[1], second, 5)] {
                let (from, to) = times(body, shift);
                f.enqueue_on(place.as_ref(), body, from, to);
            }
            f.apply(A, NOON);
            assert_eq!(derived(&f, &default), expected, "{kind:?} on {places:?}");
            assert_eq!(f.evidence().len(), evidence);
        }
        // One piece of evidence beside that of the slot before, for the kinds
        // that have any.
        let indexed = matches!(
            kind,
            Kind::DhcpLease | Kind::ArpPair | Kind::Kerberos | Kind::Ntlm
        );
        assert_eq!(evidence, 1 + usize::from(indexed), "{kind:?}");
        let bindings = 1 + usize::from(kind == Kind::ArpPair);
        assert_eq!(actual_bindings, bindings, "{kind:?}");
    }
}

/// Observations of every kind, each on several channels: some that tie in their
/// order key and differ in the values a merge keeps, some of one site and some
/// of two.
fn mixed_slot() -> Vec<Seen> {
    let mut seen: Vec<Seen> = Vec::new();
    let places = [
        None,
        untagged(P0),
        tagged(100),
        tagged(101),
        tagged(200),
        untagged(P1),
    ];
    for (n, place) in (0..).zip(&places) {
        let mut push = |body, first: i64, last: i64| {
            seen.push((place.clone(), body, t(first), t(last)));
        };
        let hostname = ["zero", "one", "two", "three", "four", "five"][n];
        let shift = i64::try_from(n).unwrap();
        // The same message everywhere, with values of its own on each channel.
        push(
            Lease {
                hostname: Some(hostname),
                secs: (n % 2 == 1).then_some(600 + u32::try_from(n).unwrap()),
                ..Lease::ack(t(10), X, 1)
            }
            .body(),
            10,
            10,
        );
        push(Lease::release(t(100), X, 1).body(), 100, 100);
        push(Lease::ack(t(120), X, 2).body(), 120, 120);
        // Sightings that overlap, of two MACs at one address.
        push(arp(3, "10.0.0.2"), 20 + shift, 60 - shift);
        push(arp(4, "10.0.0.2"), 22 + shift, 40 + shift);
        push(verified(X, "HOST1$"), 30 - shift, 50 + shift);
        push(ntlm(X), 130 - shift, 140 + shift);
        push(krb(X, REALM, "user", 11, 2), 135, 140);
        push(
            DaiObservationBody::AccountString {
                client_ip: ip(X),
                server_ip: ip("10.0.0.250"),
                source: DaiAccountSource::Ldap,
                account: "user".to_string(),
                success: Some(true),
            },
            145 - shift,
            150,
        );
        push(dns("name.example", X), 40 - shift, 45);
        push(software(X, "SSH-2.0-OpenSSH_9.6"), 40, 45 + shift);
        push(
            DaiObservationBody::Service {
                server_ip: ip(X),
                port: 22,
                proto: 6,
                external_client: n == 3,
            },
            40,
            45 + shift,
        );
        push(dhcpv6(t(50), "fd00::9", None), 50, 50);
        for (time, status) in [(60, DaiAcctStatus::Start), (90, DaiAcctStatus::Stop)] {
            push(
                radius(t(time), status, Some("10.0.0.9")),
                time,
                time + shift,
            );
        }
        for body in observed_bodies(X) {
            push(body, 150 - shift, 155);
        }
    }
    seen
}

#[test]
fn a_slot_applies_alike_in_one_call_and_in_several() {
    let run = |max_count: usize, reversed: bool| {
        let f = setup();
        let default = f.store.ensure_default_site(CUSTOMER).unwrap();
        let east = f.channel_site("east", &[member(100), member(101)], m(-10));
        let west = f.channel_site("west", &[member(200)], m(-10));
        let mut seen = mixed_slot();
        if reversed {
            seen.reverse();
        }
        for (channel, body, first, last) in &seen {
            f.enqueue_on(channel.as_ref(), body, *first, *last);
        }
        assert_eq!(f.count(super::super::super::DAI_PENDING), seen.len());
        let mut calls = 0;
        while f
            .store
            .apply_dai_slot(A, NOON, max_count, NOON)
            .unwrap()
            .is_some()
        {
            calls += 1;
        }
        assert_eq!(calls, (seen.len() - 1) / max_count);
        let mut rows: Vec<String> = f
            .derived()
            .into_iter()
            .map(|row| {
                row.replace(&default, "<default>")
                    .replace(&east, "<east>")
                    .replace(&west, "<west>")
            })
            .collect();
        rows.sort_unstable();
        rows
    };
    let expected = run(usize::MAX, false);
    for (max_count, reversed) in [(usize::MAX, true), (1, false), (2, false), (7, true)] {
        let rows = run(max_count, reversed);
        for (row, expected) in rows.iter().zip(&expected) {
            assert_eq!(row, expected, "{max_count} at a time");
        }
        assert_eq!(rows.len(), expected.len(), "{max_count} at a time");
    }
}

/// Queues the ACK of a relay on `channel`, and applies it.
fn relayed(f: &Fixture, channel: Option<&DaiChannel>, time: i64, n: u8) {
    let lease = Lease {
        giaddr: "10.9.0.1",
        ..Lease::ack(time, X, n)
    };
    f.lease_on(channel, &lease);
    f.apply(A, slot_floor(time).unwrap());
}

#[test]
fn relayed_dhcp_on_a_listed_channel_uses_the_relay_table_first() {
    let set_relay = |f: &Fixture, site: &str| {
        let entry = DaiRelaySite {
            dhcp_server: ip(SERVER),
            giaddr: ip("10.9.0.1"),
            site: site.to_string(),
        };
        let revision = f.store.dai_relay_sites(CUSTOMER).unwrap().revision;
        f.store
            .replace_dai_relay_sites(CUSTOMER, revision, &[entry])
            .unwrap();
    };
    let sites = |f: &Fixture| -> Vec<(String, i64)> {
        f.bindings().into_iter().map(|b| (b.0, b.2)).collect()
    };

    // A multi-site customer.
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.channel_site("east", &[member(100)], m(-10));
    let west = f.channel_site("west", &[], m(-10));
    relayed(&f, tagged(100).as_ref(), t(10), 1);
    assert_eq!(sites(&f), []);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::RelaySiteUnknown), 1);
    set_relay(&f, &west);
    relayed(&f, tagged(100).as_ref(), t(20), 1);
    assert_eq!(sites(&f), [(west, t(20))]);
    drop(f);

    // One with a single site in use, which its channel left meanwhile.
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f.channel_site("east", &[member(100)], m(-10));
    f.set_site_channels(&east, &[], m(2));
    assert!(!f.store.dai_sites_in_use(CUSTOMER).unwrap().multi_site);
    relayed(&f, tagged(100).as_ref(), t(10), 1);
    assert_eq!(sites(&f), [(east.clone(), t(10))]);
    relayed(&f, None, t(20), 2);
    relayed(&f, tagged(100).as_ref(), m(6), 2);
    let mut expected = vec![(east, t(10)), (default.clone(), t(20))];
    expected.sort_unstable();
    assert_eq!(sites(&f), expected);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::RelaySiteUnknown), 0);
    set_relay(&f, &default);
    relayed(&f, tagged(100).as_ref(), t(30), 3);
    assert!(sites(&f).contains(&(default, t(30))));
}

#[test]
fn a_slot_applies_at_the_sites_of_its_start() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // Listed from 12:05, removed from 12:15; all applied after that.
    let east = f.channel_site("east", &[member(100)], m(2));
    f.set_site_channels(&east, &[], m(11));
    for (slot, n) in [(15, 4), (10, 3), (5, 2), (0, 1)] {
        // The last time of the slot, so the site is not that of the record.
        let time = m(slot + 5) - 1;
        let addr = ["", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"][usize::from(n)];
        f.lease_on(tagged(100).as_ref(), &Lease::ack(time, addr, n));
        f.enqueue_on(None, &arp(10 + n, "10.0.1.1"), time, time);
    }
    f.apply_all();
    let sites: BTreeMap<IpAddr, String> = f
        .evidence_sites()
        .into_iter()
        .filter(|(_, _, kind)| *kind == Kind::DhcpLease)
        .map(|(site, ip, _)| (ip, site))
        .collect();
    let expected = [
        ("10.0.0.1", &default),
        ("10.0.0.2", &east),
        ("10.0.0.3", &east),
        ("10.0.0.4", &default),
    ]
    .map(|(addr, site)| (ip(addr), site.clone()));
    assert_eq!(sites, expected.into());
    // Without a channel, all are at the site of the sensor.
    assert!(
        f.evidence_sites()
            .iter()
            .filter(|(_, _, kind)| *kind == Kind::ArpPair)
            .all(|(site, ..)| *site == default)
    );
}
