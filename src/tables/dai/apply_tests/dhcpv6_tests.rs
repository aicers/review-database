//! `DHCPv6` binding, prefix and relay behavior.
use review_protocol::types::DaiDhcpv6Msg;

use super::kind_tests::dhcpv6;
use super::*;

const ADDR: &str = "fd00::9";

#[test]
fn replies_bind_extend_and_close_only_the_latest_client() {
    for msg in [
        DaiDhcpv6Msg::Reply,
        DaiDhcpv6Msg::Release,
        DaiDhcpv6Msg::Decline,
    ] {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
        let before = f.identifier(&mac_id(9)).unwrap();
        f.observed(A, &dhcpv6(m(1), ADDR, None), m(10), m(10));
        let row = f.binding(ADDR, m(1));
        assert_eq!(row.device, f.owner(9));
        assert_eq!(row.evidence_kind, kind_number(Kind::Dhcpv6Lease));
        assert_eq!(row.evidence_identifier, mac_id(9));
        assert_eq!(row.inactivity, 7200 * NS);
        assert_eq!(row.server_id, None);
        assert_eq!(row.lease_end, Some(m(1) + 3600 * NS));
        let mut renewal = dhcpv6(m(2), ADDR, None);
        if let DaiObservationBody::Dhcpv6Lease { duid, iaid, .. } = &mut renewal {
            *duid = vec![7];
            *iaid = 42;
        }
        f.observed(A, &renewal, m(11), m(11));
        assert_eq!(f.binding(ADDR, m(1)).last_strong, m(2));
        let mut end = dhcpv6(m(3), ADDR, None);
        if let DaiObservationBody::Dhcpv6Lease {
            msg: m,
            valid_lifetime,
            duid_mac,
            ..
        } = &mut end
        {
            *m = msg;
            *valid_lifetime = 0;
            *duid_mac = None;
        }
        f.observed(A, &end, m(12), m(12));
        assert_eq!(f.binding(ADDR, m(1)).end, None);
        if let DaiObservationBody::Dhcpv6Lease { duid, .. } = &mut end {
            *duid = vec![7];
        }
        f.observed(A, &end, m(13), m(13));
        assert_eq!(f.binding(ADDR, m(1)).end, None);
        if let DaiObservationBody::Dhcpv6Lease { iaid, .. } = &mut end {
            *iaid = 42;
        }
        f.observed(A, &end, m(14), m(14));
        let row = f.binding(ADDR, m(1));
        assert_eq!((row.end, row.end_estimated), (Some(m(3)), false));
        assert_eq!(
            f.identifier(&mac_id(9)).unwrap().last_confirmed,
            before.last_confirmed
        );
        assert_eq!(f.device(f.owner(9)).last_seen, Some(m(2)));
    }
}

#[test]
fn no_mac_owner_never_creates_or_displaces_a_device() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), ADDR, 1));
    let before = f.bindings();
    for (i, mac) in [None, Some([2, 0, 0, 0, 0, 99])].into_iter().enumerate() {
        let time = m(i64::try_from(i).unwrap() + 1);
        let mut body = dhcpv6(time, ADDR, None);
        if let DaiObservationBody::Dhcpv6Lease { duid_mac, .. } = &mut body {
            *duid_mac = mac;
        }
        f.observed(A, &body, time, time);
    }
    assert_eq!(f.devices().len(), 1);
    assert_eq!(f.bindings(), before);
    assert_eq!(f.evidence().len(), 3);
}

#[test]
fn reply_replaces_arp_dhcp_and_radius_bindings() {
    for kind in [
        Kind::ArpPair,
        Kind::DhcpLease,
        Kind::RadiusSession,
        Kind::Dhcpv6Lease,
    ] {
        for n in [1, 9] {
            let f = setup();
            let site = f.store.ensure_default_site(CUSTOMER).unwrap();
            f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
            f.applied(A, &Lease::ack(m(0), ADDR, n));
            let key = binding_key(CUSTOMER, &site, ip(ADDR), m(0));
            let mut old = f.binding(ADDR, m(0));
            old.evidence_kind = kind_number(kind);
            old.dhcpv6_client = (kind == Kind::Dhcpv6Lease).then(|| (vec![99], 42));
            let cf = f.db().cf_handle(super::super::super::DAI_BINDINGS).unwrap();
            f.db()
                .put_cf(cf, key, super::super::super::serialize(&old).unwrap())
                .unwrap();
            f.observed(A, &dhcpv6(m(1), ADDR, None), m(1), m(1));
            if kind == Kind::Dhcpv6Lease && n == 9 {
                assert_eq!(f.binding(ADDR, m(0)).end, None);
                assert_eq!(f.binding(ADDR, m(0)).last_strong, m(1));
                continue;
            }
            assert_eq!(f.binding(ADDR, m(0)).end, Some(m(1)));
            assert_eq!(f.binding(ADDR, m(1)).device, f.owner(9));
            assert_eq!(
                f.binding(ADDR, m(1)).evidence_kind,
                kind_number(Kind::Dhcpv6Lease)
            );
        }
    }
}

#[test]
fn prefixes_renew_by_body_time_and_merge_by_prefix_identity() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
    let one = f.owner(9);
    let latest = dhcpv6(m(3), "fd00:1::", Some(64));
    f.observed(A, &latest, m(3), m(3));
    f.observed(A, &dhcpv6(m(1), "fd00:1::", Some(64)), m(4), m(4));
    let detail = f.store.dai_device(CUSTOMER, one, m(5)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 1);
    let attr = &detail.observed_attributes[0];
    assert_eq!((attr.first_seen, attr.last_seen), (m(1), m(3)));
    assert_eq!(attr.body, latest);
    assert_eq!(attr.site, default);
    assert_eq!(f.spans("fd00:1::"), []);
    f.applied(A, &Lease::ack(m(0), "10.0.0.8", 8));
    let two = f.owner(8);
    let mut next = dhcpv6(m(6), "fd00:1::", Some(64));
    if let DaiObservationBody::Dhcpv6Lease { duid_mac, .. } = &mut next {
        *duid_mac = Some([2, 0, 0, 0, 0, 8]);
    }
    f.observed(A, &next, m(6), m(6));
    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    let detail = f.store.dai_device(CUSTOMER, one, m(7)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 1);
    assert_eq!(detail.observed_attributes[0].body, next);
    assert_eq!(detail.observed_attributes[0].first_seen, m(1));
}

#[test]
fn relay_placement_applies_to_evidence_bindings_closes_and_prefixes() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
    let relayed = |time, prefix| {
        let mut body = dhcpv6(time, ADDR, prefix);
        if let DaiObservationBody::Dhcpv6Lease { link_addr, .. } = &mut body {
            *link_addr = Some(ip("fd00:9::1"));
        }
        body
    };
    f.observed(A, &relayed(m(1), None), m(1), m(1));
    assert_eq!(
        f.binding_rows(CUSTOMER)
            .iter()
            .find(|(_, addr, ..)| *addr == ip(ADDR))
            .unwrap()
            .0,
        default
    );
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &NOON)
        .unwrap();
    let evidence = f.evidence().len();
    f.observed(A, &relayed(m(2), None), m(2), m(2));
    assert_eq!(f.evidence().len(), evidence);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::RelaySiteUnknown), 1);
    let entry = DaiRelaySite {
        dhcp_server: ip("fd00::fe"),
        giaddr: ip("fd00:9::1"),
        site: east.clone(),
    };
    let revision = f.store.dai_relay_sites(CUSTOMER).unwrap().revision;
    let multicast_entry = DaiRelaySite {
        dhcp_server: ip("ff05::1:3"),
        ..entry.clone()
    };
    f.store
        .replace_dai_relay_sites(CUSTOMER, revision, &[entry, multicast_entry])
        .unwrap();
    f.observed(A, &relayed(m(3), None), m(3), m(3));
    f.observed(A, &relayed(m(4), Some(64)), m(4), m(4));
    let mut end = relayed(m(5), None);
    if let DaiObservationBody::Dhcpv6Lease { msg, .. } = &mut end {
        *msg = DaiDhcpv6Msg::Release;
    }
    f.observed(A, &end, m(5), m(5));
    assert!(
        f.binding_rows(CUSTOMER)
            .iter()
            .any(|(site, _, start, row)| *site == east && *start == m(3) && row.end == Some(m(5)))
    );
    let relay_evidence: Vec<_> = f
        .rows(super::super::super::DAI_EVIDENCE)
        .into_iter()
        .map(|(key, _)| decode_evidence_key(&key).unwrap())
        .filter(|key| key.site == east)
        .collect();
    assert_eq!(relay_evidence.len(), 2);
    assert!(relay_evidence.iter().all(|key| key.ip == ip(ADDR)));
    // An earlier unrelayed prefix must not replace the latest body's attachment site.
    f.observed(A, &dhcpv6(m(3), ADDR, Some(64)), m(7), m(7));
    let detail = f
        .store
        .dai_device(CUSTOMER, f.owner(9), m(6))
        .unwrap()
        .unwrap();
    assert_eq!(detail.observed_attributes[0].site, east);
    assert_eq!(detail.observed_attributes[0].body, relayed(m(4), Some(64)));
    assert_eq!(detail.observed_attributes[0].first_seen, m(3));
    assert_eq!(detail.observed_attributes[0].last_seen, m(4));
    let mut multicast = relayed(m(6), None);
    if let DaiObservationBody::Dhcpv6Lease { server_ip, .. } = &mut multicast {
        *server_ip = ip("ff05::1:3");
    }
    let evidence = f.evidence().len();
    f.observed(A, &multicast, m(6), m(6));
    assert_eq!(f.evidence().len(), evidence);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::RelaySiteUnknown), 2);
}

#[test]
fn late_address_evidence_replays_like_time_order() {
    let run = |order: &[usize]| {
        let f = setup();
        f.store.ensure_default_site(CUSTOMER).unwrap();
        f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
        f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
        let mut end = dhcpv6(m(4), ADDR, None);
        if let DaiObservationBody::Dhcpv6Lease { msg, .. } = &mut end {
            *msg = DaiDhcpv6Msg::Release;
        }
        let bodies = [
            Lease::ack(m(1), ADDR, 1).body(),
            DaiObservationBody::ArpPair {
                mac: [2, 0, 0, 0, 0, 9],
                ip: ip(ADDR),
                vlan: None,
                gratuitous: true,
            },
            dhcpv6(m(3), ADDR, None),
            end,
            dhcpv6(m(5), ADDR, None),
        ];
        for i in order {
            let seen = m(i64::try_from(*i).unwrap() + 1);
            f.observed(A, &bodies[*i], seen, seen);
        }
        f.binding_rows(CUSTOMER)
            .into_iter()
            .filter(|(_, addr, ..)| *addr == ip(ADDR))
            .map(|(_, _, start, row)| {
                (
                    start,
                    row.end,
                    row.last_strong,
                    row.inactivity,
                    row.evidence_kind,
                    row.dhcpv6_client,
                )
            })
            .collect::<Vec<_>>()
    };
    let expected = run(&[0, 1, 2, 3, 4]);
    for order in [
        [4, 3, 2, 1, 0],
        [0, 1, 3, 4, 2],
        [0, 1, 2, 4, 3],
        [1, 2, 3, 4, 0],
        [0, 2, 3, 4, 1],
    ] {
        assert_eq!(run(&order), expected);
    }
}

#[test]
fn prefix_renewals_split_retention_and_erase_follow_attribute_rules() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // No MAC owner: prefix observations create nothing.
    f.observed(A, &dhcpv6(m(1), "fd00:1::", Some(64)), m(1), m(1));
    assert!(f.devices().is_empty());
    assert_eq!(f.evidence(), []);
    f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
    f.applied(A, &Lease::ack(m(0), "10.0.0.8", 8));
    let one = f.owner(9);
    let two = f.owner(8);
    f.observed(A, &dhcpv6(m(1), "fd00:1::", Some(64)), m(1), m(1));
    let latest = dhcpv6(m(3), "fd00:1::", Some(64));
    f.observed(A, &latest, m(3), m(3));
    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    let split = f
        .store
        .split_dai_device(CUSTOMER, one, &[DaiIdentifier::from(&mac_id(9))])
        .unwrap();
    let detail = f.store.dai_device(CUSTOMER, one, m(4)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 1);
    assert_eq!(detail.observed_attributes[0].body, latest);
    assert_eq!(
        (
            detail.observed_attributes[0].first_seen,
            detail.observed_attributes[0].last_seen
        ),
        (m(1), m(3))
    );
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, split, m(4))
            .unwrap()
            .unwrap()
            .observed_attributes,
        []
    );
    f.retention(m(3) + 180 * DAY);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES).len(), 1);
    f.retention(m(3) + 180 * DAY + 1);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES), []);
    f.observed(A, &dhcpv6(m(5), "fd00:1::", Some(64)), m(5), m(5));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES), []);
}

#[test]
fn dhcpv6_uses_historical_mac_ownership_without_aging_or_confirmation() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.update_settings(|update| update.evidence_aging_secs = 86_400);
    f.applied(A, &Lease::ack(NOON, "10.0.0.9", 9));
    let original = f.owner(9);
    let confirmed = f.identifier(&mac_id(9)).unwrap().last_confirmed;
    let later = NOON + 2 * DAY;
    f.observed(A, &dhcpv6(later, ADDR, None), later, later);
    assert_eq!(f.devices().len(), 1);
    assert_eq!(f.owner(9), original);
    assert_eq!(f.identifier(&mac_id(9)).unwrap().last_confirmed, confirmed);

    f.applied(A, &Lease::ack(NOON + 3 * DAY, "10.0.0.9", 9));
    let current = f.owner(9);
    assert_ne!(current, original);
    let before = f.device(current);
    // This earlier Reply forces replay of the later Reply after MAC ownership moved.
    f.observed(A, &dhcpv6(m(1), ADDR, None), m(1), m(1));
    assert_eq!(f.binding(ADDR, m(1)).device, original);
    assert_eq!(f.binding(ADDR, later).device, original);
    assert_eq!(f.owner(9), current);
    assert_eq!(f.device(current), before);
}

#[test]
fn dhcpv6_replay_preserves_stored_inactivity_and_latest_client_after_o4() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
    f.observed(A, &dhcpv6(m(3), ADDR, None), m(3), m(3));
    let before = f.binding(ADDR, m(3));
    f.observed(A, &verified(ADDR, "HOST9$"), m(4), m(5));
    f.update_settings(|update| update.inactivity_multiplier = 7);
    // A late unmatched Release triggers replay without changing the binding's start.
    let mut unmatched = dhcpv6(m(2), ADDR, None);
    if let DaiObservationBody::Dhcpv6Lease { msg, duid, .. } = &mut unmatched {
        *msg = DaiDhcpv6Msg::Release;
        *duid = vec![99];
    }
    f.observed(A, &unmatched, m(2), m(2));
    let replayed = f.binding(ADDR, m(3));
    assert_eq!(replayed.inactivity, before.inactivity);
    assert_eq!(replayed.dhcpv6_client, before.dhcpv6_client);
    assert_eq!(replayed.last_strong, m(5));
    let mut end = dhcpv6(m(6), ADDR, None);
    if let DaiObservationBody::Dhcpv6Lease { msg, duid_mac, .. } = &mut end {
        *msg = DaiDhcpv6Msg::Release;
        *duid_mac = None;
    }
    f.observed(A, &end, m(6), m(6));
    assert_eq!(f.binding(ADDR, m(3)).end, Some(m(6)));
}

#[test]
fn prefix_release_and_decline_leave_bindings_and_attributes_unchanged() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.9", 9));
    f.observed(A, &dhcpv6(m(1), ADDR, None), m(1), m(1));
    f.observed(A, &dhcpv6(m(2), ADDR, Some(64)), m(2), m(2));
    let bindings = f.bindings();
    let device = f.device(f.owner(9));
    let attributes = f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES);
    let evidence = f.evidence().len();
    for (time, msg) in [(m(3), DaiDhcpv6Msg::Release), (m(4), DaiDhcpv6Msg::Decline)] {
        let mut body = dhcpv6(time, ADDR, Some(64));
        if let DaiObservationBody::Dhcpv6Lease { msg: value, .. } = &mut body {
            *value = msg;
        }
        f.observed(A, &body, time, time);
    }
    assert_eq!(f.bindings(), bindings);
    assert_eq!(f.device(f.owner(9)), device);
    assert_eq!(
        f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES),
        attributes
    );
    assert_eq!(f.evidence().len(), evidence);
}
