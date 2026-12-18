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

fn dhcpv6(time: i64, addr: &str, prefix_len: Option<u8>) -> DaiObservationBody {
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

/// One body of each settable kind that applies nothing, at `addr`.
fn inert(addr: &str) -> Vec<DaiObservationBody> {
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
fn arp_radius_and_dhcpv6_addresses_index_evidence_and_change_no_device() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &Lease::ack(m(0), "10.0.0.1", 1));
    let before = device_rows(&f);
    let bindings = f.bindings();
    assert_eq!(evidence_at(&f).len(), 1);

    f.observed(A, &arp("10.0.0.1"), m(1), m(2));
    f.observed(A, &radius(m(3), Some("10.0.0.2")), m(3), m(3));
    f.observed(A, &radius(m(4), None), m(4), m(4));
    f.observed(A, &dhcpv6(m(5), "fd00::5", None), m(5), m(5));
    f.observed(A, &dhcpv6(m(6), "fd00:1::", Some(64)), m(6), m(6));
    for body in inert("10.0.0.1") {
        f.observed(A, &body, m(7), m(7));
    }

    let mut indexed = evidence_at(&f);
    indexed.retain(|(_, _, kind)| *kind != Kind::DhcpLease);
    assert_eq!(
        indexed,
        [
            (site.clone(), ip("10.0.0.1"), Kind::ArpPair),
            (site.clone(), ip("10.0.0.2"), Kind::RadiusSession),
            (site, ip("fd00::5"), Kind::Dhcpv6Lease),
        ]
    );
    // None of them is binding evidence.
    for (_, kind, row) in f.evidence() {
        if kind != Kind::DhcpLease {
            assert!(!row.is_binding_evidence(), "{kind:?}");
            assert!(!row.verified);
        }
    }
    assert_eq!(device_rows(&f), before);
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
    assert!(f.devices().is_empty());
}

#[test]
fn a_dns_name_keeps_the_dns_source_whatever_its_source() {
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
    for name in ["query.example", "cname.example", "ptr.example"] {
        assert!(
            names.contains(&(name.to_string(), NameSource::Dns)),
            "{names:?}"
        );
    }
}
