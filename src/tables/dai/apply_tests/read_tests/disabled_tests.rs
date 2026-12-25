//! Tests of the resolve of a customer with device identification off.

use super::{
    enrichment_tests::{OPTIONS, account, evidence, radius},
    *,
};
use crate::{
    DaiActiveQueryResult, DaiActiveQueryRound, DaiExplanation, DaiSharedIpEntry, HostNetworkGroup,
    tables::dai::account::AccountEvidenceSource,
};

const INTERNAL: [&str; 2] = ["10.0.0.1", "fd00::1"];
const EXTERNAL: [&str; 2] = ["203.0.113.1", "2001:db8::1"];

/// Makes `10.0.0.0/8` and `fd00::/8` the internal networks of `customer`.
pub(super) fn internal(f: &Fixture, customer: u32) {
    let ranges = ["10.0.0.0/8", "fd00::/8"].map(|cidr| cidr.parse().unwrap());
    let network = OwnedNetwork {
        name: "intranet".to_string(),
        network_type: NetworkType::Intranet,
        group: HostNetworkGroup::new(Vec::new(), ranges.to_vec(), Vec::new()),
    };
    f.store
        .customer_networks_map()
        .replace(customer, 1, vec![network])
        .unwrap();
}

/// Resolves `item` with all options on.
fn resolve(
    f: &Fixture,
    customer: u32,
    item: DaiResolveItem,
) -> Result<DaiResolveAnswer, DaiResolveItemError> {
    f.store
        .dai_resolve(customer, &[item], OPTIONS, NOW)
        .unwrap()
        .remove(0)
}

/// The answer with all options on that names nothing but the address `subject`
/// at `site`, whose display name is `name` if the answer has one.
fn plain(multi_site: bool, site: &str, name: Option<&str>, subject: String) -> DaiResolveAnswer {
    DaiResolveAnswer {
        accounts: Some(Vec::new()),
        past_ips: Some(Vec::new()),
        multi_site,
        certainty: None,
        shared_adapter: false,
        kind: DaiSubjectKind::Ip,
        subject,
        site: site.to_string(),
        site_name: name.map(ToString::to_string),
        device_name: None,
        owner_device: None,
        owner_device_name: None,
        classification: None,
        criticality: None,
        checks: BTreeSet::new(),
        devices: Vec::new(),
        evidence_sources: Vec::new(),
        explanation: Some(DaiExplanation::default()),
    }
}

/// `item` with each way to name `site`, which has `sensor`: by the token, the
/// sensor and a channel of it.
fn by_each(item: &DaiResolveItem, site: &str, sensor: &str) -> [DaiResolveItem; 3] {
    let channel = ChannelMember {
        sensor: sensor.to_string(),
        input_port: "eth0".to_string(),
        channel_vlan: None,
    };
    [
        DaiResolveItem {
            site: Some(site.to_string()),
            ..item.clone()
        },
        with_sensors(item.clone(), &[sensor]),
        with_channels(item.clone(), &[channel]),
    ]
}

#[test]
fn every_address_of_a_customer_with_one_site_is_plain() {
    let f = setup();
    switch(&f, false);
    // The other customer never turned device identification on.
    for (customer, sensor) in [(CUSTOMER, A), (OTHER, D)] {
        let site = f.store.ensure_default_site(customer).unwrap();
        internal(&f, customer);
        let settings = f.store.dai_settings(customer).unwrap();
        assert!(!settings.device_account_identification);
        for addr in INTERNAL.into_iter().chain(EXTERNAL) {
            for item in [at(None, addr, m(5)), window(None, addr, m(5), m(50))] {
                let expected = plain(false, &site, None, format!("ip:{addr}"));
                for item in by_each(&item, &site, sensor).into_iter().chain([item]) {
                    assert_eq!(resolve(&f, customer, item), Ok(expected.clone()));
                }
            }
        }
    }
}

#[test]
fn an_internal_address_of_a_multi_site_customer_carries_the_site() {
    let f = setup();
    switch(&f, false);
    for (customer, of_default, of_east) in [(CUSTOMER, A, B), (OTHER, SHARED, D)] {
        let default = f.store.ensure_default_site(customer).unwrap();
        internal(&f, customer);
        let east = f
            .dai()
            .create_site(customer, "east", &[of_east.to_string()], &[], &m(-10))
            .unwrap();
        let sites = [(&default, None, of_default), (&east, Some("east"), of_east)];
        for (site, name, sensor) in sites {
            for (addr, is_internal) in INTERNAL
                .map(|addr| (addr, true))
                .into_iter()
                .chain(EXTERNAL.map(|addr| (addr, false)))
            {
                let subject = if is_internal {
                    format!("ip:{site}/{addr}")
                } else {
                    format!("ip:{addr}")
                };
                let expected = plain(true, site, name, subject);
                for item in [at(None, addr, m(5)), window(None, addr, m(5), m(50))] {
                    for item in by_each(&item, site, sensor) {
                        assert_eq!(resolve(&f, customer, item), Ok(expected.clone()));
                    }
                    assert_eq!(
                        resolve(&f, customer, item),
                        Err(DaiResolveItemError::SiteRequired)
                    );
                }
            }
        }
    }
}

#[test]
fn a_customer_without_a_site_gets_no_answer() {
    let f = setup();
    internal(&f, OTHER);
    for addr in [INTERNAL[0], EXTERNAL[0]] {
        let item = at(None, addr, m(5));
        let [by_token, by_sensor, by_channel] = by_each(&item, "east", D);
        assert_eq!(
            resolve(&f, OTHER, by_token),
            Err(DaiResolveItemError::UnknownSite {
                site: "east".to_string()
            })
        );
        for item in [item, by_sensor, by_channel] {
            assert_eq!(resolve(&f, OTHER, item), Err(DaiResolveItemError::NoSite));
        }
    }
}

#[test]
fn options_not_asked_for_leave_their_fields_out() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    switch(&f, false);
    let options = crate::DaiResolveOptions::default();
    let item = at(None, "10.0.0.1", m(5));
    let answers = f.store.dai_resolve(CUSTOMER, &[item], options, NOW);
    let answer = answers.unwrap().remove(0).unwrap();
    assert_eq!(answer.kind, DaiSubjectKind::Ip);
    assert!(answer.accounts.is_none() && answer.past_ips.is_none());
    assert!(answer.explanation.is_none());
}

/// Puts at `site`, seen by [`A`], a device bound to 10.0.0.1, one fixed at
/// 10.0.0.2, one that owns the shared 10.0.0.3, and at 10.0.0.4 no device, with
/// accounts and an active query value.
fn fill(f: &Fixture, site: &str) {
    f.applied(A, &long_ack(m(1), "10.0.0.1", 1));
    f.applied(A, &long_ack(m(1), "10.0.0.9", 1));
    import(f, CUSTOMER, import_row("fixed", &[], &[(site, "10.0.0.2")]));
    let owner = import(f, CUSTOMER, import_row("owner", &[], &[]));
    let shared = DaiSharedIpEntry {
        site: site.to_string(),
        ip: ip("10.0.0.3"),
        owner_device: Some(owner),
        memo: String::new(),
    };
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &[shared], m(1))
        .unwrap();
    let (one, two) = (account(f, 1), account(f, 2));
    for n in 1..=4 {
        let addr = ip(&format!("10.0.0.{n}"));
        evidence(f, site, addr, m(4), one, AccountEvidenceSource::Ntlm);
        radius(f, site, addr, None, m(1), NOW, two);
    }
    super::channel_tests::query(f, site);
    let round = DaiActiveQueryRound {
        ip: ip("10.0.0.4"),
        ptr: DaiActiveQueryResult::Value(vec!["printer".to_string()]),
        nbns: DaiActiveQueryResult::NotSent,
        mdns: DaiActiveQueryResult::NotSent,
        ssdp: DaiActiveQueryResult::NotSent,
    };
    set_activity(f, site, "10.0.0.4", m(0), m(5));
    f.store
        .store_dai_active_round(CUSTOMER, site, m(4), &[round])
        .unwrap();
}

/// Resolves all addresses of [`fill`] at `site` at a covered time, in a range
/// skipped by the catch-up limit, after the compared time and over a window.
fn filled(f: &Fixture, site: &str) -> Vec<(String, DaiResolveAnswer)> {
    let mut answers = Vec::new();
    for n in 1..=4 {
        let addr = format!("10.0.0.{n}");
        for item in [
            at(Some(site), &addr, m(5)),
            at(Some(site), &addr, m(7)),
            at(Some(site), &addr, m(50)),
            window(Some(site), &addr, m(0), m(5)),
        ] {
            answers.push((addr.clone(), resolve(f, CUSTOMER, item).unwrap()));
        }
    }
    answers
}

#[test]
fn nothing_stored_about_an_address_is_answered_until_it_is_on_again() {
    for multi_site in [false, true] {
        let f = setup();
        let site = f.store.ensure_default_site(CUSTOMER).unwrap();
        if multi_site {
            f.dai()
                .create_site(CUSTOMER, "east", &[B.to_string()], &[], &m(-10))
                .unwrap();
        }
        fill(&f, &site);
        collecting(&f, A, m(30));
        set_resolver_point(&f, A, None);
        set_gap(&f, A, Kind::DhcpLease, m(6), m(8));

        let before = filled(&f, &site);
        let kinds: Vec<_> = before.iter().map(|(_, answer)| answer.kind).collect();
        let gap = DaiSubjectKind::EvidenceGap;
        let (device, addr) = (DaiSubjectKind::Device, DaiSubjectKind::Ip);
        assert_eq!(
            kinds,
            [device, device, addr, addr]
                .map(|kind| [kind, gap, gap, kind])
                .concat()
        );
        // What must not be answered while it is off is there.
        let of = |n: usize| &before[4 * (n - 1)].1;
        assert_eq!(of(1).devices, [f.owner(1)]);
        assert_eq!(of(1).past_ips.as_ref().map(Vec::len), Some(1));
        assert_eq!(of(2).evidence_sources, [DaiEvidenceSource::OperatorFixedIp]);
        assert!(of(3).owner_device.is_some());
        for n in [1, 3, 4] {
            assert!(!of(n).accounts.as_ref().unwrap().is_empty(), "{n}");
        }
        let explanation = of(4).explanation.as_ref().unwrap();
        assert_eq!(explanation.active_answers.len(), 1);

        switch(&f, false);
        for (addr, answer) in filled(&f, &site) {
            let subject = if multi_site {
                format!("ip:{site}/{addr}")
            } else {
                format!("ip:{addr}")
            };
            assert_eq!(answer, plain(multi_site, &site, None, subject));
        }
        switch(&f, true);
        // Turning it on moves the cursors, on which the evidence gaps rest.
        collecting(&f, A, m(30));
        assert_eq!(filled(&f, &site), before);
    }
}
