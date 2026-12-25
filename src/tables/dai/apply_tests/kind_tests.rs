//! Tests of applying the observation kinds a customer turns on and off.

use review_protocol::types::{
    DaiAccountSource, DaiAcctStatus, DaiDhcpClientMsg, DaiDhcpv6Msg, DaiLocalNameSource,
};

use super::*;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

fn arp(addr: &str) -> DaiObservationBody {
    DaiObservationBody::ArpPair {
        mac: MAC,
        ip: ip(addr),
        vlan: None,
        gratuitous: true,
    }
}

fn radius(time: i64, framed_ip: Option<&str>) -> DaiObservationBody {
    DaiObservationBody::RadiusSession {
        time,
        status: DaiAcctStatus::Interim,
        session_id: "s".to_string(),
        user: "bob".to_string(),
        calling_station_id: String::new(),
        calling_mac: None,
        called_station_id: String::new(),
        framed_ip: framed_ip.map(ip),
        nas_ip: ip("10.0.0.240"),
        nas_id: String::new(),
        nas_port: 0,
        nas_port_id: String::new(),
        nas_port_type: 0,
        server_ip: ip("10.0.0.241"),
    }
}

pub(super) fn dhcpv6(time: i64, addr: &str, prefix_len: Option<u8>) -> DaiObservationBody {
    DaiObservationBody::Dhcpv6Lease {
        time,
        msg: DaiDhcpv6Msg::Reply,
        duid: vec![0, 3, 0, 1, 2, 0, 0, 0, 0, 9],
        duid_type: 3,
        duid_mac: Some(MAC),
        iaid: 1,
        ip: ip(addr),
        prefix_len,
        valid_lifetime: 3600,
        preferred_lifetime: 1800,
        server_duid: vec![0, 1],
        server_ip: ip("fd00::fe"),
        link_addr: None,
    }
}

/// Sample bodies of the newly supported observation kinds, at `addr`.
pub(super) fn observed_bodies(addr: &str) -> Vec<DaiObservationBody> {
    vec![
        DaiObservationBody::DhcpFingerprint {
            mac: MAC,
            msg: DaiDhcpClientMsg::Request,
            param_req_list: vec![1, 3],
            class_id: Vec::new(),
            client_id_type: None,
            client_arch: Vec::new(),
            lease_secs: None,
            htype: 1,
            hops: 0,
            flags: 0,
            sname: String::new(),
            file: String::new(),
            ip_ttl: None,
            renewing: true,
        },
        DaiObservationBody::AccountString {
            client_ip: ip(addr),
            server_ip: ip("10.0.0.250"),
            source: DaiAccountSource::Rdp,
            account: "alice".to_string(),
            success: None,
        },
        DaiObservationBody::MdnsAdvert {
            ip: ip(addr),
            host: "printer.local".to_string(),
            services: Vec::new(),
            txt: Vec::new(),
        },
        DaiObservationBody::SynFingerprint {
            ip: ip(addr),
            mac: Some(MAC),
            ip_ttl: 64,
            df: true,
            tcp_flags: 2,
            window: 1024,
            window_scale: None,
            mss: None,
            options: Vec::new(),
        },
        DaiObservationBody::NbnsLlmnrName {
            ip: ip(addr),
            name: "DESKTOP".to_string(),
            source: DaiLocalNameSource::Llmnr,
            suffix: None,
            unit_id: None,
        },
        DaiObservationBody::SsdpAdvert {
            ip: ip(addr),
            kind: "upnp:rootdevice".to_string(),
            usn: "uuid:1".to_string(),
            server: String::new(),
        },
    ]
}

/// Returns the rows of every device family but the evidence and the IP
/// states.
fn device_rows(f: &Fixture) -> Vec<Vec<RawRow>> {
    DEVICE_FAMILIES
        .iter()
        .filter(|family| {
            **family != super::super::super::DAI_EVIDENCE
                && **family != super::super::super::DAI_IP_STATE
                && **family != super::super::super::DAI_RESOLVER_POINTS
                && !family.starts_with("dai account")
                && **family != super::super::super::DAI_LOGONS
        })
        .map(|family| f.rows(family))
        .collect()
}

/// Returns the (site, IP, kind) of every evidence row.
fn evidence_at(f: &Fixture) -> Vec<(String, IpAddr, Kind)> {
    f.rows(super::super::super::DAI_EVIDENCE)
        .into_iter()
        .map(|(key, _)| {
            let key = decode_evidence_key(&key).unwrap();
            (key.site, key.ip, key.kind)
        })
        .collect()
}

#[test]
fn unheld_dhcpv6_and_vpn_radius_leave_devices_unchanged() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let bindings = f.bindings();
    assert_eq!(evidence_at(&f).len(), 1);

    // O20 is binding evidence: it creates the device of its MAC, but the
    // address has another device's strong binding, which it leaves.
    f.observed(A, &arp("10.0.0.1"), m(1), m(2));
    assert_eq!(f.bindings(), bindings);
    let arp_device = f.owner(9);
    assert_ne!(arp_device, f.owner(1));
    assert_eq!(f.device(arp_device).identifiers, [mac_id(9)]);

    let before = device_rows(&f);
    let unheld = |time, addr, prefix| {
        let mut body = dhcpv6(time, addr, prefix);
        if let DaiObservationBody::Dhcpv6Lease { duid_mac, .. } = &mut body {
            *duid_mac = Some([2, 0, 0, 0, 0, 99]);
        }
        body
    };
    f.observed(A, &radius(m(3), Some("10.0.0.2")), m(3), m(3));
    f.observed(A, &radius(m(4), None), m(4), m(4));
    f.observed(A, &unheld(m(5), "fd00::5", None), m(5), m(5));
    f.observed(A, &unheld(m(6), "fd00:1::", Some(64)), m(6), m(6));

    let mut indexed = evidence_at(&f);
    indexed.retain(|(_, _, kind)| *kind != Kind::DhcpLease);
    assert_eq!(
        indexed,
        [
            (site.clone(), ip("10.0.0.1"), Kind::ArpPair),
            (site.clone(), ip("10.0.0.2"), Kind::RadiusSession),
            (site.clone(), ip("10.0.0.2"), Kind::RadiusSession),
            (site, ip("fd00::5"), Kind::Dhcpv6Lease),
        ]
    );
    // O20 and O31 addresses are binding evidence; these VPN O27 rows are not.
    for (_, kind, row) in f.evidence() {
        if kind != Kind::DhcpLease {
            assert_eq!(
                row.is_binding_evidence(),
                matches!(kind, Kind::ArpPair | Kind::Dhcpv6Lease),
                "{kind:?}"
            );
            assert!(!row.verified);
        }
    }
    assert_eq!(device_rows(&f), before);
    assert_eq!(f.count(super::super::super::DAI_ACCOUNTS), 1);
    assert_eq!(f.bindings(), bindings);
    assert_eq!(f.counter(CUSTOMER, DaiCounterKind::NotApplied), 0);
}

#[test]
fn the_same_arp_pair_applied_again_merges_into_its_evidence() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &arp("10.0.0.1"), m(1), m(1));
    f.observed(A, &arp("10.0.0.1"), m(2), m(3));
    let evidence = f.evidence();
    assert_eq!(evidence.len(), 1);
    let (last_seen, kind, row) = &evidence[0];
    assert_eq!((*last_seen, *kind), (m(3), Kind::ArpPair));
    assert_eq!(row.first_seen, m(1));
    assert_eq!(
        row.arp,
        Some(super::super::device::ArpDecision::Evidence { switched: false })
    );
    // One device and one binding, extended by the merged sighting.
    let device = f.owner(9);
    assert_eq!(f.devices().len(), 1);
    assert_eq!(f.spans("10.0.0.1"), [(m(1), None)]);
    let binding = f.binding("10.0.0.1", m(1));
    assert_eq!((binding.device, binding.last_strong), (device, m(3)));
    assert_eq!(f.device(device).last_seen, Some(m(3)));
}

#[test]
fn dns_names_map_each_source() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let device = f.owner(1);
    for (minute, (name, source)) in [
        ("query.example", DaiDnsNameSource::Query),
        ("cname.example", DaiDnsNameSource::Canonical),
        ("ptr.example", DaiDnsNameSource::Ptr),
    ]
    .into_iter()
    .enumerate()
    {
        let time = m(i64::try_from(minute).unwrap() + 1);
        let body = DaiObservationBody::DnsName {
            name: name.to_string(),
            ip: ip("10.0.0.1"),
            source,
        };
        f.observed(A, &body, time, time);
    }
    let names: Vec<(String, NameSource)> = f
        .device(device)
        .names
        .iter()
        .map(|name| (name.value.clone(), name.source))
        .collect();
    for (name, source) in [
        ("query.example", NameSource::DnsQuery),
        ("cname.example", NameSource::DnsCanonical),
        ("ptr.example", NameSource::DnsPtr),
    ] {
        assert!(names.contains(&(name.to_string(), source)), "{names:?}");
    }
    let sources: Vec<_> = f
        .rows(super::super::super::DAI_DEVICE_CHANGES)
        .iter()
        .flat_map(|(_, value)| {
            let entry: ChangeEntry = super::super::super::deserialize(value).unwrap();
            entry
                .fields
                .into_iter()
                .filter(|field| field.path == "names")
        })
        .map(|field| serde_json::from_str::<serde_json::Value>(&field.after).unwrap())
        .collect();
    for source in ["dns_query", "dns_canonical", "dns_ptr"] {
        assert!(sources.iter().any(|value| value["source"] == source));
    }
}

#[test]
fn fingerprints_are_independent_and_attributes_require_covering_bindings() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let bodies = observed_bodies("10.0.0.1");
    for body in &bodies {
        f.observed(A, body, m(1), m(2));
    }
    assert!(f.devices().is_empty());
    assert_eq!(f.evidence(), []);
    assert_eq!(f.rows(super::super::super::DAI_DHCP_FINGERPRINTS).len(), 1);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES), []);
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let device = f.owner(9);
    f.observed(A, &bodies[0], m(0), m(3));
    let before = f.device(device);
    let bindings = f.bindings();
    let evidence = f.evidence();
    // A SYN without a MAC stores an attribute but does not touch the device.
    let mut syn = bodies[3].clone();
    if let DaiObservationBody::SynFingerprint { mac, .. } = &mut syn {
        *mac = None;
    }
    f.observed(A, &syn, m(1), m(2));
    assert_eq!(f.device(device), before);
    let detail = f.store.dai_device(CUSTOMER, device, m(3)).unwrap().unwrap();
    assert_eq!(detail.dhcp_fingerprints.len(), 1);
    assert_eq!(
        (
            detail.dhcp_fingerprints[0].first_seen,
            detail.dhcp_fingerprints[0].last_seen
        ),
        (m(0), m(3))
    );
    assert_eq!(detail.observed_attributes.len(), 1);
    assert_eq!(detail.observed_attributes[0].site, site);
    assert_eq!(detail.observed_attributes[0].ip, ip("10.0.0.1"));
    // A mismatching MAC also stores without touching.
    if let DaiObservationBody::SynFingerprint { mac, .. } = &mut syn {
        *mac = Some([2, 0, 0, 0, 0, 8]);
    }
    f.observed(A, &syn, m(1), m(3));
    assert_eq!(f.device(device), before);
    f.observed(A, &bodies[3], m(1), m(4));
    assert_eq!(f.device(device).last_seen, Some(m(4)));
    assert_eq!(f.device(device).version, before.version);
    assert_eq!(f.bindings(), bindings);
    assert_eq!(f.evidence(), evidence);
    let mut mdns = bodies[2].clone();
    if let DaiObservationBody::MdnsAdvert { host, services, .. } = &mut mdns {
        host.clear();
        services.push("_ipp._tcp".to_string());
    }
    let changes = f.rows(super::super::super::DAI_DEVICE_CHANGES);
    f.observed(A, &mdns, m(2), m(4));
    f.observed(A, &bodies[5], m(2), m(4));
    assert_eq!(f.device(device).version, before.version);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), changes);
    let detail = f.store.dai_device(CUSTOMER, device, m(4)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 5);
    assert_eq!(
        detail
            .observed_attributes
            .iter()
            .map(|a| a.kind)
            .collect::<Vec<_>>(),
        [
            Kind::MdnsAdvert,
            Kind::SynFingerprint,
            Kind::SynFingerprint,
            Kind::SynFingerprint,
            Kind::SsdpAdvert
        ]
    );
}

#[test]
fn local_names_keep_sources_and_ignore_unit_id() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let device = f.owner(9);
    let identifiers = f.device(device).identifiers;
    let mut bodies = observed_bodies("10.0.0.1");
    f.observed(A, &bodies[2], m(1), m(1));
    f.observed(A, &bodies[4], m(2), m(2));
    if let DaiObservationBody::NbnsLlmnrName {
        source,
        unit_id,
        name,
        ..
    } = &mut bodies[4]
    {
        *source = DaiLocalNameSource::Nbns;
        *unit_id = Some([2, 1, 2, 3, 4, 5]);
        *name = "NBNS".to_string();
    }
    f.observed(A, &bodies[4], m(3), m(3));
    let row = f.device(device);
    assert_eq!(row.identifiers, identifiers);
    assert_eq!(row.representative_name(), Some("printer.local"));
    for source in [NameSource::Mdns, NameSource::Llmnr, NameSource::Nbns] {
        assert!(row.names.iter().any(|n| n.source == source));
    }
    let changes = f.rows(super::super::super::DAI_DEVICE_CHANGES);
    let changes: Vec<ChangeEntry> = changes
        .iter()
        .map(|(_, v)| super::super::super::deserialize(v).unwrap())
        .collect();
    for source in ["mdns", "llmnr", "nbns"] {
        assert!(
            changes
                .iter()
                .any(|entry| format!("{entry:?}").contains(source))
        );
    }
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_ATTRIBUTES), []);
}

#[test]
fn observed_rows_expire_and_customer_deletion_erases_them() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let bodies = observed_bodies("10.0.0.1");
    for i in [0, 3] {
        f.observed(A, &bodies[i], m(1), m(1));
    }
    f.retention(m(1) + 180 * DAY);
    for family in [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ] {
        assert_eq!(f.count(family), 1);
    }
    f.retention(m(1) + 180 * DAY + 1);
    for family in [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ] {
        assert_eq!(f.count(family), 0);
    }
    for i in [0, 3] {
        f.observed(A, &bodies[i], m(1), m(1));
    }
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    for family in [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ] {
        assert_eq!(f.count(family), 0);
    }
}

#[test]
fn attribute_merge_and_split_follow_attachment_address() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    f.applied(A, &Lease::ack(m(0), "10.0.0.2", 8));
    for (n, time) in [(9, m(1)), (8, m(2))] {
        let mut body = observed_bodies("10.0.0.1")[0].clone();
        if let DaiObservationBody::DhcpFingerprint { mac, .. } = &mut body {
            mac[5] = n;
        }
        f.observed(A, &body, time, time);
    }
    let one = f.owner(9);
    let two = f.owner(8);
    for addr in ["10.0.0.1", "10.0.0.2"] {
        f.observed(A, &observed_bodies(addr)[5], m(1), m(2));
    }
    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, one, m(3))
            .unwrap()
            .unwrap()
            .observed_attributes
            .len(),
        2
    );
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, one, m(3))
            .unwrap()
            .unwrap()
            .dhcp_fingerprints
            .len(),
        2
    );
    let new = f
        .store
        .split_dai_device(CUSTOMER, one, &[DaiIdentifier::from(&mac_id(8))])
        .unwrap();
    for (device, addr) in [(one, "10.0.0.1"), (new, "10.0.0.2")] {
        let detail = f.store.dai_device(CUSTOMER, device, m(3)).unwrap().unwrap();
        assert_eq!(detail.observed_attributes.len(), 1);
        assert_eq!(detail.dhcp_fingerprints.len(), 1);
        assert_eq!(detail.observed_attributes[0].ip, ip(addr));
    }
}

#[test]
fn backup_online_restore_keeps_observed_rows() {
    let mut f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let bodies = observed_bodies("10.0.0.1");
    for i in [0, 3] {
        f.observed(A, &bodies[i], m(1), m(1));
    }
    let before = [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ]
    .map(|family| f.rows(family));
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    let after = [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ]
    .map(|family| f.rows(family));
    assert_eq!(before, after);
}

#[test]
fn same_body_merge_widens_times_and_keeps_the_latest_attachment() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let one = f.owner(9);
    let body = observed_bodies("10.0.0.1")[5].clone();
    f.observed(A, &body, m(1), m(2));
    let east = f
        .dai()
        .create_site(
            CUSTOMER,
            "east",
            &[B.to_string()],
            &[],
            &(NOON - FIVE_MINUTES),
        )
        .unwrap();
    f.applied(B, &Lease::ack(m(3), "10.0.0.1", 8));
    let two = f.owner(8);
    f.observed(B, &body, m(4), m(5));
    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    let detail = f.store.dai_device(CUSTOMER, one, m(6)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 1);
    assert_eq!(detail.observed_attributes[0].site, east);
    assert_eq!(
        (
            detail.observed_attributes[0].first_seen,
            detail.observed_attributes[0].last_seen
        ),
        (m(1), m(5))
    );
    // Reapplying the earlier sighting cannot narrow it.
    f.observed(A, &body, m(1), m(2));
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, one, m(6))
            .unwrap()
            .unwrap()
            .observed_attributes,
        detail.observed_attributes
    );
}

#[test]
fn fingerprints_without_a_default_site_are_not_applied() {
    let f = setup();
    let before = f.counter(OTHER, DaiCounterKind::NotApplied);
    f.observed(D, &observed_bodies("10.0.0.1")[0], m(1), m(1));
    assert_eq!(f.counter(OTHER, DaiCounterKind::NotApplied), before + 1);
    assert_eq!(f.rows(super::super::super::DAI_DHCP_FINGERPRINTS), []);
}

#[test]
fn observed_detail_orders_each_list_by_latest_sighting() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let device = f.owner(9);
    let before = f.device(device);
    let changes = f.rows(super::super::super::DAI_DEVICE_CHANGES);
    let mut fingerprint = observed_bodies("10.0.0.1")[0].clone();
    f.observed(A, &fingerprint, m(1), m(1));
    if let DaiObservationBody::DhcpFingerprint { param_req_list, .. } = &mut fingerprint {
        param_req_list.push(6);
    }
    f.observed(A, &fingerprint, m(3), m(3));
    assert_eq!(f.device(device), before);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), changes);

    let mut syn = observed_bodies("10.0.0.1")[3].clone();
    if let DaiObservationBody::SynFingerprint { mac, .. } = &mut syn {
        *mac = None;
    }
    f.observed(A, &syn, m(1), m(1));
    if let DaiObservationBody::SynFingerprint { window, .. } = &mut syn {
        *window = 2048;
    }
    f.observed(A, &syn, m(3), m(3));
    let detail = f.store.dai_device(CUSTOMER, device, m(4)).unwrap().unwrap();
    assert_eq!(
        detail
            .dhcp_fingerprints
            .iter()
            .map(|r| r.last_seen)
            .collect::<Vec<_>>(),
        [m(3), m(1)]
    );
    assert_eq!(
        detail
            .observed_attributes
            .iter()
            .map(|r| r.last_seen)
            .collect::<Vec<_>>(),
        [m(3), m(1)]
    );
    assert_eq!(f.device(device), before);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), changes);
}

#[test]
fn observed_attributes_need_the_whole_sighting_covered_and_widen_repeats() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(1), "10.0.0.1", 9));
    let device = f.owner(9);
    let mut bodies = observed_bodies("10.0.0.1");
    if let DaiObservationBody::MdnsAdvert { host, services, .. } = &mut bodies[2] {
        host.clear();
        services.push("_ipp._tcp".to_string());
    }
    let before = f.device(device);
    let changes = f.rows(super::super::super::DAI_DEVICE_CHANGES);
    let bindings = f.bindings();
    for i in [2, 3, 5] {
        // The last sighting is covered, but the first predates the binding.
        f.observed(A, &bodies[i], m(0), m(2));
    }
    assert_eq!(f.count(super::super::super::DAI_DEVICE_ATTRIBUTES), 0);
    assert_eq!(f.device(device), before);
    for i in [2, 3, 5] {
        f.observed(A, &bodies[i], m(3), m(4));
        f.observed(A, &bodies[i], m(2), m(3));
    }
    let detail = f.store.dai_device(CUSTOMER, device, m(5)).unwrap().unwrap();
    assert_eq!(detail.observed_attributes.len(), 3);
    for attribute in detail.observed_attributes {
        assert_eq!((attribute.first_seen, attribute.last_seen), (m(2), m(4)));
    }
    assert_eq!(f.device(device).version, before.version);
    assert_eq!(f.rows(super::super::super::DAI_DEVICE_CHANGES), changes);
    assert_eq!(f.bindings(), bindings);
}

#[test]
fn disabling_kinds_keeps_pending_and_stored_observed_rows() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let kinds = [Kind::DhcpFingerprint, Kind::SynFingerprint];
    f.update_settings(|settings| {
        for kind in kinds {
            if !settings.observation_kinds.contains(&kind) {
                settings.observation_kinds.push(kind);
            }
        }
    });
    let bodies = observed_bodies("10.0.0.1");
    for i in [0, 3] {
        f.enqueue(A, &bodies[i], m(1), m(2));
    }
    f.update_settings(|settings| settings.observation_kinds.retain(|k| !kinds.contains(k)));
    f.apply_all();
    for family in [
        super::super::super::DAI_DHCP_FINGERPRINTS,
        super::super::super::DAI_DEVICE_ATTRIBUTES,
    ] {
        assert_eq!(f.count(family), 1);
    }
}

#[test]
fn split_uses_the_last_sighting_after_the_address_changes_owner() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let body = observed_bodies("10.0.0.1")[5].clone();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let one = f.owner(9);
    f.observed(A, &body, m(1), m(2));
    f.applied(A, &Lease::ack(m(3), "10.0.0.1", 8));
    let two = f.owner(8);
    f.observed(A, &body, m(4), m(5));
    f.store
        .merge_dai_devices(
            CUSTOMER,
            one,
            &[two],
            &crate::DaiDeviceContextEdit::default(),
        )
        .unwrap();
    let new = f
        .store
        .split_dai_device(CUSTOMER, one, &[DaiIdentifier::from(&mac_id(8))])
        .unwrap();
    let original = f.store.dai_device(CUSTOMER, one, m(6)).unwrap().unwrap();
    let split = f.store.dai_device(CUSTOMER, new, m(6)).unwrap().unwrap();
    assert_eq!(original.observed_attributes, []);
    assert_eq!(split.observed_attributes.len(), 1);
    assert_eq!(
        (
            split.observed_attributes[0].first_seen,
            split.observed_attributes[0].last_seen
        ),
        (m(1), m(5))
    );
}

#[test]
fn matching_syn_reactivates_only_the_device_and_txt_alone_is_an_attribute() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 9));
    let device = f.owner(9);
    let mut row = f.device(device);
    row.activity = Activity::NotSeen;
    f.put(
        super::super::super::DAI_DEVICES,
        &device_key(CUSTOMER, device),
        &row,
    );
    let bindings = f.bindings();
    f.observed(A, &observed_bodies("10.0.0.1")[3], m(1), m(2));
    assert_eq!(f.device(device).activity, Activity::Active);
    assert_eq!(f.bindings(), bindings);
    f.observed(
        A,
        &DaiObservationBody::MdnsAdvert {
            ip: ip("10.0.0.1"),
            host: String::new(),
            services: Vec::new(),
            txt: vec!["key=value".to_string()],
        },
        m(3),
        m(3),
    );
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, device, m(4))
            .unwrap()
            .unwrap()
            .observed_attributes
            .len(),
        2
    );
}
