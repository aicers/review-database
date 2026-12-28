//! Tests of the resolve of endpoints: the device, the site and the certainty.

use super::*;
use crate::{
    DaiCheckReason, DaiCriticality, DaiDeviceCheck, DaiEndpointResolveAnswer,
    DaiEndpointResolveItem, DaiResolveOptions, DaiResolvedEndpoint,
    tables::{
        DAI_CHECK_MATCHES, DAI_FIXED_IPS,
        dai::{
            check::{MatchRow, match_key},
            host_mac::{Adapter, HostMacRow, host_mac_key},
        },
    },
};

/// The minutes in a day.
const DAILY: i64 = 24 * 60;

fn over(from: i64, to: i64) -> DaiResolveWhen {
    DaiResolveWhen::Window {
        from: m(from),
        to: m(to),
    }
}

fn when(time: i64) -> DaiResolveWhen {
    DaiResolveWhen::At(m(time))
}

fn item(n: u128, when: DaiResolveWhen) -> DaiEndpointResolveItem {
    DaiEndpointResolveItem {
        endpoint: id(n),
        when,
    }
}

impl World {
    /// Returns the answer for endpoint `n` at `now`.
    fn answer_for(&self, n: u128, when: DaiResolveWhen, now: i64) -> DaiEndpointResolveAnswer {
        self.store
            .dai_resolve_endpoints(CUSTOMER, &[item(n, when)], false, now)
            .unwrap()
            .remove(0)
            .unwrap()
    }

    /// Returns the device endpoint `n` was on.
    fn was_on(&self, n: u128, when: DaiResolveWhen) -> Option<Uuid> {
        let device = self.answer_for(n, when, NOW).device?;
        assert_eq!(device.subject, format!("dev:{}", device.device));
        let source = DaiEvidenceSource::Observation(SELF);
        assert_eq!(device.evidence_sources, [source]);
        Some(device.device)
    }

    /// Returns the site of endpoint `n`, which has a device.
    fn site_for(&self, n: u128, when: DaiResolveWhen) -> Option<String> {
        self.answer_for(n, when, NOW).device.unwrap().site
    }

    fn is_certain(&self, n: u128, when: DaiResolveWhen, now: i64) -> bool {
        let device = self.answer_for(n, when, now).device.unwrap();
        device.certainty == DaiCertainty::High
    }

    /// Stores a binding of `addr` at `site` from minute `start` to `end`.
    fn bind(&self, site: &str, addr: &str, (start, end): (i64, i64), row: BindingRow) {
        let row = BindingRow {
            end: Some(m(end)),
            last_strong: m(end),
            ..row
        };
        let device = row.device;
        let key = binding_key(CUSTOMER, site, ip(addr), m(start));
        self.put(DAI_BINDINGS, &key, &row);
        let key = device_binding_key(CUSTOMER, device, site, ip(addr), m(start));
        self.put(DAI_DEVICE_BINDINGS, &key, &());
    }

    /// Stores that endpoint `n` reported MAC `mac` from `first` to `last`.
    fn put_mac(&self, n: u128, mac: u8, first: i64, last: i64) {
        let row = HostMacRow {
            first,
            last,
            adapter: Adapter::Ethernet,
        };
        let key = host_mac_key(CUSTOMER, &mac_id(mac).value, id(n));
        self.put(DAI_HOST_MACS, &key, &row);
    }

    /// Stores that endpoint `n` reported `addr` at `site` from `first` to `last`.
    fn put_told(&self, n: u128, (site, addr): (&str, &str), first: i64, last: i64) {
        let report = Report {
            endpoint: id(n),
            first,
            last,
            confirmed: false,
            end: None,
            extends_after: None,
        };
        let dai = self.dai();
        dai.write(|txn| dai.put_report(txn, (CUSTOMER, site, ip(addr)), &report))
            .unwrap();
    }

    fn detached(&self, n: u128, device: Uuid, time: i64) -> Uuid {
        let dai = self.dai();
        dai.write(|txn| dai.detach_endpoint(txn, CUSTOMER, device, id(n), m(time)))
            .unwrap()
    }
}

/// Returns an office with two sites, in which endpoints 1 and 2 are on one device
/// without any binding, the sites and the device.
fn pair() -> (World, [String; 2], Uuid) {
    let mut w = office();
    let east = w
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
        .unwrap();
    let sites = [w.site(), east];
    let device = w.joins(1, &[], -600);
    w.report(2, own_hw(2), m(-600));
    w.put_on(2, device, m(-600));
    assert_eq!(w.count(DAI_BINDINGS), 0);
    (w, sites, device)
}

// ---- Items ----

#[test]
fn each_item_gets_its_own_result_in_order() {
    let mut w = office();
    let a = w.joins(1, &[], 0);
    let b = w.joins(2, &[], 0);
    let resolve = |items: &[DaiEndpointResolveItem]| {
        w.store.dai_resolve_endpoints(CUSTOMER, items, true, NOW)
    };
    assert_eq!(resolve(&[]).unwrap(), []);
    let items = [
        item(2, when(1)),
        item(1, over(5, 4)),
        item(1, when(1)),
        item(77, when(1)),
        item(1, over(1, 1)),
        item(1, when(1)),
        item(2, over(0, 9)),
    ];
    let results = resolve(&items).unwrap();
    let inverted = DaiResolveItemError::InvertedWindow {
        from: m(5),
        to: m(4),
    };
    assert_eq!(results[1], Err(inverted));
    let devices: Vec<_> = results
        .iter()
        .map(|result| match result {
            Ok(answer) => {
                assert_eq!(answer.accounts, Some(Vec::new()));
                answer.device.as_ref().map(|device| device.device)
            }
            Err(_) => None,
        })
        .collect();
    let (a, b) = (Some(a), Some(b));
    assert_eq!(devices, [b, None, a, None, a, a, b]);
    assert_eq!(results[2], results[4]);
    assert_eq!(results[2], results[5]);

    let mut many = vec![item(1, when(1)); DAI_RESOLVE_MAX_ITEMS];
    assert_eq!(resolve(&many).unwrap().len(), DAI_RESOLVE_MAX_ITEMS);
    many.push(item(1, when(1)));
    let error = resolve(&many).unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&DaiResolveError::TooManyItems { count: 1_001 })
    );
}

// ---- The device ----

#[test]
fn an_unknown_endpoint_is_not_told_from_others() {
    let mut w = office();
    w.alive(1, m(0));
    assert_eq!(w.device_of(1), None);
    // The endpoint of another customer has a device there.
    let dai = w.dai();
    let device = id(500);
    w.put(
        DAI_DEVICES,
        &device_key(OTHER, device),
        &w.device(w.device_of_mac(1)),
    );
    let held = IdentifierRow {
        device: Some(device),
        last_confirmed: m(0),
        earlier_owners: Vec::new(),
    };
    dai.write(|txn| dai.put_identifier(txn, OTHER, &endpoint_id(THEIRS), &held))
        .unwrap();
    let theirs = [item(THEIRS, when(1))];
    let found = w.store.dai_resolve_endpoints(OTHER, &theirs, false, NOW);
    let found = found.unwrap().remove(0).unwrap().device.unwrap();
    assert_eq!(found.device, device);

    for wanted in [false, true] {
        let items = [1, THEIRS, 77].map(|n| item(n, when(1)));
        let results = w
            .store
            .dai_resolve_endpoints(CUSTOMER, &items, wanted, NOW)
            .unwrap();
        for result in results {
            let expected = DaiEndpointResolveAnswer {
                device: None,
                accounts: wanted.then(Vec::new),
            };
            assert_eq!(result, Ok(expected));
        }
    }
}

#[test]
fn the_time_of_the_wait_for_a_device_gives_that_device() {
    let mut w = world();
    let holder = w.leased(lan(1), "10.0.0.1", m(0));
    w.interfaces_received(1, &[(LAN, lan(1))], m(0) - DAY, m(10));
    w.had(1, "192.168.0.7", m(30), m(35));
    w.alive(1, m(40));
    assert_eq!(w.was_on(1, when(41)), None);
    w.process(&[1], m(10) + DAY);
    let device = w.device_of(1).unwrap();
    assert_ne!(device, holder);
    for time in [-DAILY, 0, 41, 10 + DAILY, 11 + DAILY] {
        assert_eq!(w.was_on(1, when(time)), Some(device), "{time}");
    }
}

#[test]
fn after_merges_every_time_gives_the_survivor() {
    let mut w = office();
    let [a, b, c] = [1, 2, 3].map(|n| w.joins(n, &[], 0));
    merge_in(&w.dai(), b, &[a]).unwrap();
    let whens = [when(-9), when(0), when(60), when(99), over(-9, 99)];
    for at in whens {
        assert_eq!(w.was_on(1, at), Some(b));
    }
    merge_in(&w.dai(), c, &[b]).unwrap();
    for at in whens {
        assert_eq!(w.was_on(1, at), Some(c));
    }
    // Also by an ownership row that names a merged device.
    let mut row = w.identifier(&endpoint_id(1)).unwrap();
    row.device = Some(a);
    let key = identifier_key(CUSTOMER, &endpoint_id(1));
    w.put(DAI_DEVICE_IDENTIFIERS, &key, &row);
    assert_eq!(w.was_on(1, when(5)), Some(c));
}

#[test]
fn a_split_moves_the_past_and_a_detachment_does_not() {
    let (w, _, device) = pair();
    let new = split_in(&w.dai(), device, &[endpoint_id(2)]).unwrap();
    for at in [when(-9), when(59), when(60), when(99), over(-9, 99)] {
        assert_eq!(w.was_on(2, at), Some(new));
        assert_eq!(w.was_on(1, at), Some(device));
    }

    drop(w);
    let (w, _, device) = pair();
    let new = w.detached(2, device, 30);
    for (at, expected) in [
        (when(-700), device),
        (when(29), device),
        (DaiResolveWhen::At(m(30) - 1), device),
        (when(30), new),
        (when(31), new),
        (over(0, 29), device),
        // The end of the window decides.
        (over(0, 30), new),
        (over(0, 99), new),
    ] {
        assert_eq!(w.was_on(2, at), Some(expected), "{at:?}");
    }
    assert_eq!(w.was_on(1, when(99)), Some(device));
}

#[test]
fn a_vdi_taken_off_its_device_was_on_it_while_that_is_stored() {
    let mut w = world();
    w.update_settings(|update| update.history_retention_days = Some(90));
    let device = w.device_of_mac(1);
    w.on_device(2, hw(2, Some(2)), device);
    set_vdi_in(&w.dai(), 2, true);
    w.process(&[2], m(2));
    let removed = m(1) + 90 * DAY + 1;
    w.retention(removed);
    assert_eq!(w.device_of(2), None);
    let at = DaiResolveWhen::At;
    assert_eq!(w.was_on(2, when(-5)), Some(device));
    assert_eq!(w.was_on(2, at(removed - 1)), Some(device));
    assert_eq!(w.was_on(2, at(removed)), None);
    assert_eq!(w.was_on(2, at(removed + 1)), None);
    let across = DaiResolveWhen::Window {
        from: m(1),
        to: removed,
    };
    assert_eq!(w.was_on(2, across), None);
    // Until the earlier owner is as old as the history too.
    w.retention(removed + 91 * DAY);
    assert_eq!(w.was_on(2, when(1)), None);
}

// ---- As in the answer for its address ----

#[test]
fn an_address_and_its_endpoint_give_the_same_device() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -30);
    w.reports(1, X, 0, 60);
    w.edit(device, |edit| {
        edit.add_name("pc", NameSource::Operator, m(0));
    });
    let mut row = w.device(device);
    row.criticality = Some(DaiCriticality::Critical);
    w.put(DAI_DEVICES, &device_key(CUSTOMER, device), &row);
    let check = DaiDeviceCheck::CriticalWithoutOwner;
    let matched = MatchRow {
        first_matched_at: m(0),
        reason: DaiCheckReason::CriticalWithoutOwner,
    };
    let key = match_key(CUSTOMER, check, device);
    w.put(DAI_CHECK_MATCHES, &key, &matched);

    let of_address = |w: &World| {
        let options = DaiResolveOptions::default();
        let items = [at(None, X, m(30))];
        let answers = w.store.dai_resolve(CUSTOMER, &items, options, NOW);
        answers.unwrap().remove(0).unwrap()
    };
    let answer = of_address(&w);
    let of_endpoint = |w: &World| w.answer_for(1, when(30), NOW).device.unwrap();
    let found = of_endpoint(&w);
    let DaiResolvedEndpoint {
        subject,
        device_name,
        classification,
        criticality,
        checks,
        site,
        ..
    } = found.clone();
    assert_eq!(subject, answer.subject);
    assert_eq!((found.device, &device_name), (device, &answer.device_name));
    assert_eq!(device_name.as_deref(), Some("pc"));
    assert_eq!(Some(classification), answer.classification);
    assert_eq!(criticality, answer.criticality);
    assert_eq!(criticality, Some(DaiCriticality::Critical));
    assert_eq!(checks, answer.checks);
    assert_eq!(checks, BTreeSet::from([check]));
    assert_eq!(site, Some(answer.site));

    // Off, it reads the same.
    w.off();
    assert_eq!(of_endpoint(&w), found);
    // Declared shared, which ends its binding, the address is no device's.
    w.share(&[X], 45);
    assert_eq!(of_address(&w).subject, format!("ip:{X}"));
    assert_eq!(of_endpoint(&w), found);
}

// ---- The site ----

#[test]
fn the_site_is_the_one_of_all_bindings_of_the_endpoint() {
    let (w, [default, east], device) = pair();
    assert_eq!(w.site_for(1, when(10)), None, "none");
    // A fixed IP is no binding.
    let key = address_key(CUSTOMER, &east, ip(Y));
    w.put(DAI_FIXED_IPS, &key, &device);
    assert_eq!(w.site_for(1, when(10)), None);

    let own = || binding_of(device, endpoint_id(1), None);
    w.bind(&east, X, (0, 100), own());
    w.bind(&east, Y, (0, 100), own());
    let found = w.answer_for(1, when(10), NOW).device.unwrap();
    assert_eq!(found.site.as_ref(), Some(&east));
    assert_eq!(found.site_name.as_deref(), Some("east"));
    // The end is not part of it.
    for (at, inside) in [
        (when(-1), false),
        (when(0), true),
        (when(99), true),
        (when(100), false),
        (over(-9, -1), false),
        (over(-9, 0), true),
        (over(99, 200), true),
        (over(100, 200), false),
    ] {
        let expected = inside.then(|| east.clone());
        assert_eq!(w.site_for(1, at), expected, "{at:?}");
    }
    // One of the other endpoint at another site changes nothing for this one.
    w.bind(
        &default,
        X,
        (0, 300),
        binding_of(device, endpoint_id(2), None),
    );
    assert_eq!(w.site_for(1, when(10)), Some(east.clone()));
    let found = w.answer_for(2, when(10), NOW).device.unwrap();
    assert_eq!(found.site.as_ref(), Some(&default));
    assert_eq!(found.site_name, None, "the default site has none");

    // At two sites, one after the other: a time has one, and a window none.
    w.bind(&default, Y, (100, 200), own());
    assert_eq!(w.site_for(1, when(99)), Some(east.clone()));
    assert_eq!(w.site_for(1, when(100)), Some(default));
    assert_eq!(w.site_for(1, over(99, 100)), None);
}

#[test]
fn a_customer_with_one_site_has_no_site_name_and_no_site_by_default() {
    let mut w = office();
    let device = w.joins(1, &[], 0);
    assert_eq!(w.site_for(1, when(10)), None);
    let site = w.site();
    w.bind(&site, X, (0, 60), binding_of(device, endpoint_id(1), None));
    let found = w.answer_for(1, when(10), NOW).device.unwrap();
    assert_eq!((found.site, found.site_name), (Some(site), None));
}

#[test]
fn a_binding_of_a_mac_counts_while_the_endpoint_has_it() {
    let (w, [default, _], device) = pair();
    // A long binding a sensor started.
    let end = 60 * DAILY;
    w.bind(&default, X, (0, end), binding_of(device, mac_id(7), None));
    assert_eq!(w.site_for(1, when(500)), None);
    w.put_mac(1, 7, m(560), m(600));
    let month = 30 * DAILY;
    for (at, had) in [
        (DaiResolveWhen::At(m(500) - 1), false),
        (when(500), true),
        (when(600 + month), true),
        (DaiResolveWhen::At(m(600 + month) + 1), false),
        (over(0, 499), false),
        (over(0, 500), true),
        (over(600 + month, 50 * DAILY), true),
        (over(601 + month, 50 * DAILY), false),
        // Only at a time at which the binding is in effect.
        (over(-100, -1), false),
    ] {
        assert_eq!(w.site_for(1, at).is_some(), had, "{at:?}");
        assert_eq!(w.site_for(2, at), None, "another endpoint of the device");
    }
    // The binding has to be in effect while the endpoint has the MAC.
    w.bind(&default, Y, (0, 400), binding_of(device, mac_id(8), None));
    w.put_mac(2, 8, m(460) + 1, m(600));
    assert_eq!(w.site_for(2, over(0, 1000)), None);
    w.put_mac(2, 8, m(460) - 1, m(600));
    assert_eq!(w.site_for(2, over(0, 1000)), Some(default));
}

#[test]
fn a_binding_counts_for_an_hour_after_the_endpoint_reported_the_address() {
    let (w, [default, east], device) = pair();
    // A former endpoint id started it.
    let row = binding_of(device, endpoint_id(6), None);
    w.bind(&default, X, (0, 1000), row);
    // Another address, another site and another endpoint.
    w.put_told(1, (&default, Y), m(0), m(900));
    w.put_told(1, (&east, X), m(0), m(900));
    w.put_told(2, (&default, X), m(800), m(900));
    assert_eq!(w.site_for(1, when(300)), None);
    w.put_told(1, (&default, X), m(200), m(400));
    for (at, told) in [
        (DaiResolveWhen::At(m(200) - 1), false),
        (when(200), true),
        (when(460), true),
        (DaiResolveWhen::At(m(460) + 1), false),
        (over(0, 199), false),
        (over(0, 200), true),
        (over(460, 790), true),
        (over(461, 790), false),
    ] {
        assert_eq!(w.site_for(1, at).is_some(), told, "{at:?}");
    }
    assert_eq!(w.site_for(2, when(300)), None);
    assert_eq!(w.site_for(2, when(850)), Some(default));
}

#[test]
fn a_shared_mac_gives_its_site_to_the_chosen_endpoint_only() {
    let (w, [default, _], device) = pair();
    // Both endpoints have the MAC.
    for n in [1, 2] {
        w.put_mac(n, 7, m(0), m(600));
    }
    let of_mac = || binding_of(device, mac_id(7), None);
    let chosen = |n| BindingRow {
        endpoint: Some(id(n)),
        ..of_mac()
    };
    let undecided = BindingRow {
        shared_mac: true,
        ..of_mac()
    };
    let sites = |row: BindingRow| {
        w.bind(&default, X, (0, 600), row);
        [1, 2].map(|n| w.site_for(n, when(300)).is_some())
    };
    assert_eq!(sites(of_mac()), [true, true]);
    assert_eq!(sites(chosen(1)), [true, false]);
    assert_eq!(sites(chosen(2)), [false, true]);
    assert_eq!(sites(undecided.clone()), [false, false]);
    // The endpoint's own reports of the address still tell.
    w.put_told(1, (&default, X), m(250), m(260));
    assert_eq!(sites(chosen(2)), [true, true]);
    assert_eq!(sites(undecided), [true, false]);
}

#[test]
fn bindings_that_sensors_and_a_former_endpoint_id_started_give_the_site() {
    // DHCP, ARP and DHCPv6 bind the MAC the endpoint reported.
    let bodies = [
        lease(1, X, 0, 86_400).body(),
        arp(1, X),
        reply(1, X, 0, 86_400),
    ];
    for body in bodies {
        let mut w = office();
        w.joins(1, &[wired(1, X)], -30);
        w.observed(A, &body, m(0), m(0));
        assert_eq!(w.site_for(1, when(5)), Some(w.site()), "{body:?}");
    }
    // A reinstalled PC goes on with the binding of its former id.
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -30);
    w.reports(1, X, 0, 60);
    w.report(2, own_hw(2), m(61));
    w.put_on(2, device, m(61));
    w.nics(2, &[wired(1, X)], 62);
    w.reports(2, X, 65, 120);
    assert_eq!(w.held(X).len(), 1);
    assert_eq!(w.binding(X, m(0)).evidence_identifier, endpoint_id(1));
    assert_eq!(w.site_for(2, when(100)), Some(w.site()));
}

#[test]
fn a_dhcpv6_binding_whose_evidence_is_the_endpoint_id_is_its_own() {
    let (w, [_, east], device) = pair();
    let row = BindingRow {
        evidence_kind: kind_number(Kind::Dhcpv6Lease),
        ..binding_of(device, endpoint_id(1), None)
    };
    w.bind(&east, "fd00::7", (0, 100), row);
    assert_eq!(w.site_for(1, when(10)), Some(east));
    assert_eq!(w.site_for(2, when(10)), None);
}

#[test]
fn bindings_of_the_device_before_the_endpoint_left_are_not_of_the_new_one() {
    let (w, [default, east], device) = pair();
    w.bind(&east, X, (0, 30), binding_of(device, endpoint_id(2), None));
    let new = w.detached(2, device, 30);
    w.bind(&default, Y, (30, 90), binding_of(new, endpoint_id(2), None));
    assert_eq!(w.site_for(2, when(29)), Some(east));
    assert_eq!(w.site_for(2, over(0, 60)), Some(default));
}

// ---- The certainty ----

#[test]
fn a_duplicated_key_lowers_the_certainty_now_and_for_its_last_day() {
    let mut w = office();
    w.joins(1, &[], -600);
    w.joins(2, &[], -600);
    // It counts as duplicated until minute 0 plus a day.
    w.store.record_dai_duplicate_key(id(1), m(0), m(0)).unwrap();
    let until = m(DAILY);
    let at = DaiResolveWhen::At;
    for (asked, now, certain) in [
        // While it lasts, any time.
        (when(-500), until - 1, false),
        (when(-500), until, true),
        (at(m(0) - 1), until, true),
        (when(0), until, false),
        (at(until - 1), until + 1, false),
        (at(until), until + 1, true),
        (over(-500, -1), until, true),
        (over(-500, 0), until, false),
        (over(DAILY - 1, DAILY + 5), until, false),
        (over(DAILY, DAILY + 5), until, true),
        (over(-500, DAILY + 5), until, false),
    ] {
        assert_eq!(w.is_certain(1, asked, now), certain, "{asked:?} {now}");
        assert!(w.is_certain(2, asked, now));
    }
}

#[test]
fn a_conflict_on_an_identifier_of_the_endpoint_lowers_the_certainty() {
    let mut w = office();
    w.os_table(1, "member_server", "corp.example", "pc", m(-60));
    let device = w.joins(1, &[wired(1, X)], -60);
    let other = w.joins(2, &[wired(2, Y)], -60);
    w.report(3, own_hw(3), m(-60));
    w.put_on(3, device, m(-60));
    let account = account_id("PC$@CORP.EXAMPLE");
    let own = [machine(101), smbios(101), account.clone()];
    // One on another endpoint of the device, and others the endpoint does not go by.
    let foreign = [machine(103), smbios(103), mac_id(1), endpoint_id(1)];
    assert!(w.is_certain(1, when(0), NOW));
    let forget = |identifier: &Identifier| {
        let dai = w.dai();
        dai.delete_prefix(&dai.conflicts, &identifier_key(CUSTOMER, identifier))
            .unwrap();
    };
    for state in [Open, Acknowledged, Dismissed] {
        for identifier in &own {
            w.put_dispute(identifier, &[device, other], state);
            let certain = state == Dismissed;
            assert_eq!(w.is_certain(1, when(0), NOW), certain, "{identifier:?}");
            assert!(w.is_certain(2, when(0), NOW));
            forget(identifier);
        }
        for identifier in &foreign {
            w.put_dispute(identifier, &[device, other], state);
            assert!(w.is_certain(1, when(0), NOW), "{identifier:?}");
            forget(identifier);
        }
    }

    // Whichever device holds it.
    for identifier in &own {
        let mut row = w.identifier(identifier).unwrap();
        row.device = Some(other);
        let key = identifier_key(CUSTOMER, identifier);
        w.put(DAI_DEVICE_IDENTIFIERS, &key, &row);
        w.put_dispute(identifier, &[device, other], Open);
        assert!(!w.is_certain(1, when(0), NOW), "{identifier:?}");
        forget(identifier);
    }

    // A VDI has no hardware identifiers, but its account.
    w.put_dispute(&machine(101), &[device, other], Open);
    set_vdi_in(&w.dai(), 1, true);
    assert!(w.is_certain(1, when(0), NOW));
    w.put_dispute(&account, &[device, other], Open);
    assert!(!w.is_certain(1, when(0), NOW));
}

#[test]
fn a_machine_account_counts_only_by_a_usable_table_of_a_windows_endpoint() {
    let account = account_id("PC$@CORP.EXAMPLE");
    let disputed = |w: &World| {
        let device = w.device_of(1).unwrap();
        w.put_dispute(&account, &[device, id(900)], Open);
    };
    let mut w = office();
    w.os_table(1, "member_server", "corp.example", "pc", m(0));
    w.joins(1, &[], 0);
    disputed(&w);
    let month = m(0) + 30 * DAY;
    assert!(!w.is_certain(1, when(0), month));
    assert!(w.is_certain(1, when(0), month + 1));

    drop(w);

    // Confirmed by the end of the last mark, and after it.
    for (confirmed, usable) in [(m(DAILY), false), (m(DAILY) + 1, true)] {
        let mut w = office();
        w.joins(1, &[], 0);
        w.store.record_dai_duplicate_key(id(1), m(0), m(0)).unwrap();
        w.os_table(1, "member_server", "corp.example", "pc", confirmed);
        disputed(&w);
        let now = m(2 * DAILY);
        assert_eq!(w.is_certain(1, DaiResolveWhen::At(now), now), !usable);
    }

    // A Linux host has no machine account of this kind.
    let mut w = office();
    w.os_table(1, "member_server", "corp.example", "pc", m(0));
    w.interfaces(1, &[], m(0));
    let report = DaiEndpointReport {
        os_family: DaiHostOsFamily::Linux,
        ..report_of(1, own_hw(1), m(0))
    };
    w.store.store_dai_endpoint_report(&report).unwrap();
    w.process(&[1], m(0));
    disputed(&w);
    assert!(w.is_certain(1, when(0), NOW));
}

#[test]
fn neither_the_sensors_nor_the_bindings_lower_the_certainty() {
    let (w, [default, _], device) = pair();
    let row = BindingRow {
        shared_mac: true,
        ..binding_of(device, endpoint_id(1), None)
    };
    w.bind(&default, X, (0, 60), row);
    // Every sensor is behind, so the address gives an evidence gap.
    for sensor in [A, B] {
        set_cursor(&w, sensor, Kind::DhcpLease, m(-60), true);
        set_last_record(&w, sensor, m(-60));
    }
    let items = [at(Some(&default), X, m(30))];
    let options = DaiResolveOptions::default();
    let answers = w.store.dai_resolve(CUSTOMER, &items, options, NOW);
    let answer = answers.unwrap().remove(0).unwrap();
    assert_eq!(answer.kind, DaiSubjectKind::EvidenceGap);
    assert!(w.is_certain(1, when(30), NOW));
}
