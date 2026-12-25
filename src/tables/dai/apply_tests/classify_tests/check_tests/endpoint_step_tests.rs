//! Tests of the steps by which `endpoint_missing` goes: the endpoints of the device,
//! the pairs that may be one machine, the endpoints without a device, and those of
//! another one whose reports have a site or none.

use review_protocol::types::DaiHostOsFamily;

use super::super::super::super::{
    auto_merge::QueueRow,
    duplicate_candidate::DevicePair,
    endpoint::{ReportRow, endpoint_key},
    host_evidence::{DcMachine, Report},
};
use super::*;
use crate::{
    DaiAuditPolicyState, DaiDuplicateCandidateState as State, DaiDuplicateEvidence as Evidence,
    DaiEndpointHardware, DaiNetworkSite,
    tables::{
        DAI_DEVICE_IDENTIFIERS, DAI_DUPLICATE_CANDIDATES, DAI_ENDPOINT_REPORTS, DAI_MERGE_QUEUE,
    },
};

const MISSING: Check = Check::EndpointMissing;
const FROM: i64 = NOW - 7 * DAY;
const MARGIN: i64 = 5 * MINUTE;
/// The number of the endpoint that reports [`ADDR`] in most tests, and that of the
/// device of another one.
const ENDPOINT: u16 = 0xe0;
const HOME: u16 = 0x99;

/// A fixture with a device that `endpoint_missing` judges, bound to [`ADDR`] at `site`
/// for the whole period, and an endpoint at an unrelated address.
struct Office {
    f: Fixture,
    device: Uuid,
    site: String,
}

fn office(multi_site: bool) -> Office {
    let f = checked();
    if multi_site {
        f.dai()
            .create_site(CUSTOMER, "Other", &[B.to_string()], &[], &(NOW - 60 * DAY))
            .unwrap();
    }
    f.report("192.0.2.200", NOW);
    configure(&f.store, |checks| checks.endpoint_missing.enabled = true).unwrap();
    let device = f.add(1, |row| row.created = FROM);
    f.classify_as(
        device,
        Values {
            kind: Some((DaiDeviceType::Workstation, MEDIUM)),
            family: Some((DaiOsFamily::Windows, MEDIUM)),
            ..Values::default()
        },
    );
    let site = f.first_site();
    f.bind_on(device, &site, ADDR, FROM, None);
    Office { f, device, site }
}

impl Office {
    fn verdict(&self) -> &'static str {
        self.f.first_verdict(MISSING, NOW)
    }

    /// Puts endpoint `n` on `device`.
    fn link(&self, n: u16, device: Uuid) {
        let id = Identifier::endpoint(uuid(n));
        let row = IdentifierRow {
            device: Some(device),
            last_confirmed: NOW,
            earlier_owners: Vec::new(),
        };
        self.f
            .put(DAI_DEVICE_IDENTIFIERS, &identifier_key(CUSTOMER, &id), &row);
        if device == self.device {
            self.f.alter(device, |row| row.identifiers.push(id));
        }
    }

    /// Stores that the latest status report of endpoint `n` was received at `time`.
    fn latest_report(&self, n: u16, time: i64) {
        let row = ReportRow {
            received_at: time,
            first_received_at: time,
            hardware: DaiEndpointHardware {
                machine_id_hash: [0; 32],
                smbios_uuid: None,
                smbios_serial: None,
            },
            audit_policy: DaiAuditPolicyState::Applied,
            os_family: DaiHostOsFamily::Windows,
        };
        let key = endpoint_key(CUSTOMER, uuid(n));
        self.f.put(DAI_ENDPOINT_REPORTS, &key, &row);
    }

    fn pair_key(&self) -> Vec<u8> {
        DevicePair::new(self.device, uuid(HOME))
            .unwrap()
            .key(CUSTOMER)
    }

    fn queue(&self) {
        let row = QueueRow {
            queued_at: NOW,
            endpoint: uuid(ENDPOINT),
            mac: "02:00:00:00:00:01".to_string(),
        };
        self.f.put(DAI_MERGE_QUEUE, &self.pair_key(), &row);
    }

    /// Stores a duplicate candidate of the device with `evidence` in `state`.
    fn candidate(&self, evidence: &[Evidence], state: State) {
        let evidence: std::collections::BTreeSet<_> = evidence.iter().copied().collect();
        let dismissed = (state == State::Dismissed).then_some(NOW);
        let row = (evidence, NOW, state, dismissed);
        self.f.put(DAI_DUPLICATE_CANDIDATES, &self.pair_key(), &row);
    }

    /// Stores a report row of endpoint `n` for `addr` at `site` from `first` to `last`.
    fn stored_report(&self, n: u16, site: &str, addr: &str, (first, last): (i64, i64)) {
        let dai = self.f.dai();
        let row = Report {
            endpoint: uuid(n),
            first,
            last,
            confirmed: false,
            end: None,
            extends_after: None,
        };
        dai.write(|txn| dai.put_report(txn, (CUSTOMER, site, ip(addr)), &row))
            .unwrap();
    }

    fn clear_evidence(&self) {
        let dai = self.f.dai();
        dai.delete_prefix(&dai.host_evidence, &customer_key(CUSTOMER))
            .unwrap();
    }

    /// Gives the addresses of `network` that `server`, or any endpoint, reports the
    /// site of the device, or empties the table.
    fn table(&self, rows: &[(&str, Option<u16>)]) {
        let rows: Vec<_> = rows
            .iter()
            .map(|(network, server)| DaiNetworkSite {
                network: network.parse().unwrap(),
                server: server.map(uuid),
                site: self.site.clone(),
            })
            .collect();
        let table = crate::DaiNetworkSites { rows, revision: 1 };
        self.f.put(
            crate::tables::DAI_NETWORK_SITES,
            &customer_key(CUSTOMER),
            &table,
        );
    }
}

// ---- The first step ----

#[test]
fn an_endpoint_of_the_device_counts_by_its_latest_report() {
    let o = office(true);
    o.link(ENDPOINT, o.device);
    assert_eq!(o.verdict(), "match", "it never reported");
    for (time, expected) in [(FROM - 1, "match"), (FROM, "none"), (NOW, "none")] {
        o.latest_report(ENDPOINT, time);
        assert_eq!(o.verdict(), expected);
    }
    // The days are those of the settings.
    configure(&o.f.store, |checks| checks.endpoint_missing.days = 1).unwrap();
    o.latest_report(ENDPOINT, NOW - DAY - 1);
    assert_eq!(o.verdict(), "match");
    o.latest_report(ENDPOINT, NOW - DAY);
    assert_eq!(o.verdict(), "none");
}

#[test]
fn an_endpoint_of_the_device_wins_over_every_later_step() {
    let o = office(true);
    o.link(ENDPOINT, o.device);
    o.latest_report(ENDPOINT, NOW);
    o.queue();
    o.candidate(&[Evidence::SameEndpoint], State::Open);
    o.link(0xe2, uuid(HOME));
    let history = o.f.store.senta_endpoint_ip_history_map();
    for n in [0xe1, 0xe2] {
        history.record(CUSTOMER, uuid(n), &[ip(ADDR)], NOW).unwrap();
    }
    for site in [o.site.clone(), "elsewhere".to_string()] {
        o.f.active_at(&site, ADDR, NOW);
    }
    assert_eq!(o.verdict(), "none");
    // Without its report, the pair decides, then the endpoint without a device.
    o.latest_report(ENDPOINT, FROM - 1);
    assert_eq!(o.verdict(), "endpoint_undecided");
}

#[test]
fn an_address_the_endpoint_of_the_device_reported_does_not_count_by_itself() {
    let o = office(true);
    o.link(ENDPOINT, o.device);
    o.latest_report(ENDPOINT, FROM - 1);
    o.f.report(ADDR, FROM - 1);
    assert_eq!(o.verdict(), "match");
}

// ---- The second step ----

#[test]
fn a_device_that_may_be_another_one_is_not_judged() {
    let o = office(false);
    assert_eq!(o.verdict(), "match");
    o.queue();
    assert_eq!(o.verdict(), "endpoint_undecided");
    o.f.db()
        .delete_cf(o.f.db().cf_handle(DAI_MERGE_QUEUE).unwrap(), o.pair_key())
        .unwrap();
    for (evidence, state, expected) in [
        (
            &[Evidence::SameEndpoint][..],
            State::Open,
            "endpoint_undecided",
        ),
        (
            &[Evidence::SameName, Evidence::SameEndpoint],
            State::Open,
            "endpoint_undecided",
        ),
        (&[Evidence::SameEndpoint], State::Dismissed, "match"),
        (
            &[Evidence::SameName, Evidence::SameFingerprint],
            State::Open,
            "match",
        ),
    ] {
        o.candidate(evidence, state);
        assert_eq!(o.verdict(), expected, "{evidence:?} {state:?}");
    }
}

#[test]
fn an_undecided_device_loses_its_match_and_wins_over_the_later_steps() {
    let o = office(true);
    assert_eq!(o.f.verdict(MISSING, NOW), "match");
    o.queue();
    assert_eq!(o.f.verdict(MISSING, NOW), "endpoint_undecided");
    // An endpoint without a device, and one of another device without a site.
    o.f.report(ADDR, NOW);
    assert_eq!(o.verdict(), "endpoint_undecided");
    o.link(ENDPOINT, uuid(HOME));
    assert_eq!(o.verdict(), "endpoint_undecided");
}

// ---- The third step ----

#[test]
fn an_endpoint_without_a_device_counts_by_the_sites_of_the_address() {
    let o = office(true);
    o.f.report(ADDR, NOW);
    // Active at no site, at one and at two.
    assert_eq!(o.verdict(), "none");
    o.f.active_at(&o.site, ADDR, NOW);
    assert_eq!(o.verdict(), "none");
    o.f.active_at("elsewhere", ADDR, NOW);
    assert_eq!(o.verdict(), "site_ambiguous");
    // The site of its report makes no difference.
    o.table(&[("10.0.0.0/8", None)]);
    assert_eq!(o.verdict(), "site_ambiguous");
    // Another such address at one site decides.
    o.f.bind_on(o.device, &o.site, "10.0.0.2", FROM, None);
    o.f.report("10.0.0.2", NOW);
    assert_eq!(o.verdict(), "none");
}

#[test]
fn an_endpoint_without_a_device_wins_over_one_of_another_device() {
    let o = office(true);
    let history = o.f.store.senta_endpoint_ip_history_map();
    o.link(0xe2, uuid(HOME));
    history
        .record(CUSTOMER, uuid(0xe2), &[ip(ADDR)], NOW)
        .unwrap();
    assert_eq!(o.verdict(), "site_ambiguous");
    // The address of the one is not that of the other.
    o.f.bind_on(o.device, &o.site, "10.0.0.2", FROM, None);
    o.f.report("10.0.0.2", NOW);
    assert_eq!(o.verdict(), "none");
}

// ---- The fourth step ----

#[test]
fn a_report_of_another_device_counts_only_without_a_site() {
    // One site in use decides every report.
    let o = office(false);
    o.link(ENDPOINT, uuid(HOME));
    o.f.report(ADDR, NOW);
    assert_eq!(o.verdict(), "match");
    drop(o);

    let o = office(true);
    o.f.report(ADDR, NOW);
    assert_eq!(o.verdict(), "none", "it has no device yet");
    o.link(ENDPOINT, uuid(HOME));
    assert_eq!(o.verdict(), "site_ambiguous");
    // The network-to-site table, for every endpoint, this one and another one.
    for (rows, expected) in [
        (&[("10.0.0.0/8", None)][..], "match"),
        (&[("10.0.0.0/8", Some(ENDPOINT))], "match"),
        (&[("10.0.0.0/8", Some(0xe2))], "site_ambiguous"),
        (&[("192.0.2.0/24", None)], "site_ambiguous"),
        (&[], "site_ambiguous"),
    ] {
        o.table(rows);
        assert_eq!(o.verdict(), expected, "{rows:?}");
    }
    // A stored report, at whatever site, also one that is no longer there.
    for (n, site, addr, expected) in [
        (ENDPOINT, o.site.as_str(), ADDR, "match"),
        (ENDPOINT, "elsewhere", ADDR, "match"),
        (ENDPOINT, "elsewhere", "10.0.0.9", "site_ambiguous"),
        (0xe2, "elsewhere", ADDR, "site_ambiguous"),
    ] {
        o.clear_evidence();
        o.stored_report(n, site, addr, (NOW - HOUR, NOW));
        assert_eq!(o.verdict(), expected, "{n} {site} {addr}");
    }
    // A machine account that names the endpoint as the controller is none.
    o.clear_evidence();
    let dai = o.f.dai();
    let machine = DcMachine {
        dc: uuid(ENDPOINT),
        account: "PC01$@CORP.EXAMPLE".to_string(),
        first: NOW - HOUR,
        last: NOW,
    };
    dai.write(|txn| dai.put_dc_machine(txn, (CUSTOMER, &o.site, ip(ADDR)), &machine))
        .unwrap();
    assert_eq!(o.verdict(), "site_ambiguous");
}

#[test]
fn a_stored_report_decides_the_time_it_overlaps() {
    // The endpoint reported the address at one moment, `at`.
    let at = NOW - DAY;
    for (first, last, expected) in [
        (at - HOUR, at - MARGIN - 1, "site_ambiguous"),
        (at - HOUR, at - MARGIN, "match"),
        (at + MARGIN, at + HOUR, "match"),
        (at + MARGIN + 1, at + HOUR, "site_ambiguous"),
    ] {
        let o = office(true);
        o.link(ENDPOINT, uuid(HOME));
        o.f.report(ADDR, at);
        o.stored_report(ENDPOINT, &o.site, ADDR, (first, last));
        assert_eq!(o.verdict(), expected, "{first} {last}");
    }
}

#[test]
fn a_stored_report_decides_one_that_only_the_margin_has_meet_the_binding() {
    let o = office(true);
    o.link(ENDPOINT, uuid(HOME));
    let (start, end) = (NOW - DAY, NOW - HOUR);
    o.f.clear_bindings();
    o.f.bind_on(o.device, &o.site, ADDR, start, Some(end));
    for reported in [start - MARGIN, end - 1 + MARGIN] {
        o.f.clear_reports();
        o.f.report("192.0.2.200", NOW);
        o.f.report(ADDR, reported);
        o.clear_evidence();
        assert_eq!(o.verdict(), "site_ambiguous");
        o.stored_report(ENDPOINT, &o.site, ADDR, (reported, reported));
        assert_eq!(o.verdict(), "match");
    }
}

#[test]
fn one_report_without_a_site_is_enough() {
    let o = office(true);
    o.link(ENDPOINT, uuid(HOME));
    // Two periods, of which the stored row decides the first.
    o.f.report(ADDR, NOW - 2 * DAY);
    o.stored_report(ENDPOINT, &o.site, ADDR, (NOW - 2 * DAY, NOW - 2 * DAY));
    assert_eq!(o.verdict(), "match");
    o.f.report(ADDR, NOW - DAY);
    assert_eq!(o.verdict(), "site_ambiguous");
}

#[test]
fn a_report_counts_only_while_the_device_held_the_address() {
    let o = office(true);
    o.link(ENDPOINT, uuid(HOME));
    let judged = |start, end, reported| {
        o.f.clear_bindings();
        o.f.clear_reports();
        o.f.report("192.0.2.200", NOW);
        o.f.bind_on(o.device, &o.site, ADDR, start, Some(end));
        o.f.report(ADDR, reported);
        o.verdict()
    };
    let (start, end) = (NOW - DAY, NOW - HOUR);
    assert_eq!(judged(start, end, start - MARGIN - 1), "match");
    assert_eq!(judged(start, end, start - MARGIN), "site_ambiguous");
    assert_eq!(judged(start, end, end - 1 + MARGIN), "site_ambiguous");
    assert_eq!(judged(start, end, end + MARGIN), "match");
}

#[test]
fn a_binding_from_a_dhcpv6_lease_counts_too() {
    const V6: &str = "2001:db8::7";
    let o = office(true);
    o.link(ENDPOINT, uuid(HOME));
    o.f.clear_bindings();
    o.f.bind_on(o.device, &o.site, V6, FROM, None);
    let key = binding_key(CUSTOMER, &o.site, ip(V6), FROM);
    let mut row = o.f.binding(V6, FROM);
    row.evidence_kind = super::super::super::super::kind_number(Kind::Dhcpv6Lease);
    o.f.put(crate::tables::DAI_BINDINGS, &key, &row);
    assert_eq!(o.verdict(), "match");
    o.f.report(V6, NOW);
    assert_eq!(o.verdict(), "site_ambiguous");
}

// ---- The fifth step ----

#[test]
fn a_pc_at_home_no_longer_hides_an_office_device() {
    let o = office(true);
    o.link(ENDPOINT, uuid(HOME));
    o.f.report(ADDR, NOW);
    o.f.active_at(&o.site, ADDR, NOW);
    assert_eq!(o.verdict(), "site_ambiguous");
    // The operator completes the table, which decides past reports too.
    o.table(&[("10.0.0.0/8", None)]);
    assert_eq!(o.f.verdict(MISSING, NOW), "match");
    assert_eq!(
        o.f.stored_matches(MISSING)[&o.device].reason,
        DaiCheckReason::EndpointMissing {
            from: FROM,
            to: NOW
        }
    );
}
