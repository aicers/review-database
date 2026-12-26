//! Tests of the duplicate candidates: which pairs a run stores, dismissals,
//! merges, reads, retention and the races between them.

use std::cmp::Reverse;

use super::super::conflict::ConflictRow;
use super::super::duplicate_candidate::{set_before_commit_hook, set_computed_hook};
use super::super::observed::{ObservedRow, mac_text};
use super::super::operator::set_before_operation_commit_hook;
use super::super::self_report::ClassificationRow;
use super::super::unknown_fingerprints::set_after_read_snapshot_hook;
use super::*;
use crate::{
    DaiActivityChange, DaiConfidence, DaiConflictCandidate, DaiConflictState,
    DaiDeviceClassification, DaiDeviceContextEdit, DaiDuplicateCandidate,
    DaiDuplicateCandidateError as Refusal, DaiDuplicateCandidatePageKey,
    DaiDuplicateCandidateState as State, DaiDuplicateEvidence as Evidence, DaiInferenceEvidence,
    DaiInferenceOrigin, DaiInferredValue, DaiInputKind, DaiOsFamily, DaiPage, DaiPageDirection,
    DaiPageRequest, DaiVerdict,
};

const FAMILY: &str = super::super::super::DAI_DUPLICATE_CANDIDATES;
/// The time of the runs that do not say otherwise.
const NOW: i64 = NOON + HOUR;

/// A stored pair: its device numbers, time first raised and dismissal.
type Pair = (u128, u128, i64, Option<i64>);

fn dev(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn mac_of(n: u128) -> [u8; 6] {
    let [.., high, low] = n.to_be_bytes();
    [0x02, 0, 0, 0, high, low]
}

fn mac_ident(n: u128) -> Identifier {
    Identifier::mac(&mac_text(mac_of(n)))
}

fn open(a: u128, b: u128, raised: i64) -> Pair {
    (a, b, raised, None)
}

fn all() -> DaiPageRequest<DaiDuplicateCandidatePageKey> {
    DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: usize::MAX,
    }
}

fn key_of(pair: &DaiDuplicateCandidate) -> DaiDuplicateCandidatePageKey {
    (
        Reverse(pair.first_raised),
        pair.first.device.device,
        pair.second.device.device,
    )
}

fn dhcp_body(n: u128, params: &[u8]) -> DaiObservationBody {
    DaiObservationBody::DhcpFingerprint {
        mac: mac_of(n),
        msg: review_protocol::types::DaiDhcpClientMsg::Request,
        param_req_list: params.to_vec(),
        class_id: b"MSFT 5.0".to_vec(),
        client_id_type: None,
        client_arch: Vec::new(),
        lease_secs: None,
        htype: 1,
        hops: 0,
        flags: 0,
        sname: String::new(),
        file: String::new(),
        ip_ttl: None,
        renewing: false,
    }
}

fn run_in(db: &rocksdb::OptimisticTransactionDB, now: i64) {
    open_dai(db)
        .find_duplicate_candidates(CUSTOMER, now)
        .unwrap();
}

fn merge_in(db: &rocksdb::OptimisticTransactionDB, survivor: u128, others: &[u128]) {
    let others: Vec<Uuid> = others.iter().copied().map(dev).collect();
    open_dai(db)
        .merge_devices(
            CUSTOMER,
            dev(survivor),
            &others,
            &DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
}

impl Fixture {
    /// Writes device `n` of `customer`, last seen at `last_seen`, with
    /// `names` and MAC `n`.
    fn device_of(
        &self,
        customer: u32,
        n: u128,
        names: &[(NameSource, &str)],
        last_seen: Option<i64>,
    ) {
        let row = DeviceRow {
            identifiers: vec![mac_ident(n)],
            names: names
                .iter()
                .map(|(source, value)| DeviceName {
                    value: (*value).to_string(),
                    source: *source,
                    last_seen: NOON,
                })
                .collect(),
            dhcp_server_seen: None,
            first_seen: last_seen,
            last_seen,
            created: NOON,
            verdict: Verdict::Observed,
            activity: Activity::Active,
            origin: super::super::device::Origin::Observation,
            operator_asset_id: None,
            tags: Vec::new(),
            owner: None,
            criticality: None,
            memo: String::new(),
            fixed_ips: BTreeSet::new(),
            operator_classification: crate::DaiOperatorClassification::default(),
            version: 1,
        };
        self.put(
            super::super::super::DAI_DEVICES,
            &device_key(customer, dev(n)),
            &row,
        );
        self.put(
            super::super::super::DAI_DEVICE_IDENTIFIERS,
            &identifier_key(customer, &mac_ident(n)),
            &IdentifierRow {
                device: Some(dev(n)),
                last_confirmed: NOON,
                earlier_owners: Vec::new(),
            },
        );
    }

    /// Writes device `n` with the DHCP names `names`.
    fn named(&self, n: u128, names: &[&str]) {
        let names: Vec<_> = names.iter().map(|name| (NameSource::Dhcp, *name)).collect();
        self.device_of(CUSTOMER, n, &names, Some(NOON));
    }

    fn set_device_state(
        &self,
        n: u128,
        verdict: Option<DaiVerdict>,
        activity: Option<DaiActivityChange>,
    ) {
        self.dai()
            .set_device_states(CUSTOMER, &[dev(n)], verdict, activity, &NOW)
            .unwrap();
    }

    fn os(&self, n: u128, family: Option<DaiOsFamily>, conflict: bool) {
        let mut classification = DaiDeviceClassification::default();
        classification.os_family.inferred = family.map(|value| DaiInferredValue {
            value,
            grade: Some(DaiConfidence::Low),
            origin: DaiInferenceOrigin::Pack,
        });
        if conflict {
            classification.os_family.conflict = [DaiOsFamily::Linux, DaiOsFamily::Windows]
                .map(|value| DaiConflictCandidate {
                    value,
                    grade: DaiConfidence::High,
                    evidence: DaiInferenceEvidence {
                        input: DaiInputKind::Dhcp,
                        rule_id: None,
                        observed: String::new(),
                    },
                })
                .to_vec();
        }
        self.put(
            super::super::super::DAI_DEVICE_CLASSIFICATION,
            &device_key(CUSTOMER, dev(n)),
            &ClassificationRow {
                result: classification,
                ..ClassificationRow::default()
            },
        );
    }

    fn dhcp(&self, n: u128, params: &[u8]) {
        let dai = self.dai();
        let row = ObservedRow {
            body: dhcp_body(n, params),
            first_seen: NOON,
            last_seen: NOON,
        };
        dai.write(|txn| dai.write_fingerprint(txn, CUSTOMER, &mac_text(mac_of(n)), &row))
            .unwrap();
    }

    fn bind(&self, n: u128, addr: &str, start: i64, last_strong: i64, end: Option<i64>) {
        let address = ip(addr);
        self.put(
            super::super::super::DAI_BINDINGS,
            &binding_key(CUSTOMER, "site0000", address, start),
            &BindingRow {
                end,
                device: dev(n),
                evidence_kind: 1,
                evidence_identifier: mac_ident(n),
                server_id: None,
                last_strong,
                inactivity: 30 * DAY,
                end_estimated: false,
                exclusion_close: false,
                tentative: false,
                device_by_ndp: false,
                lease_end: None,
                dhcpv6_client: None,
                endpoint: None,
                shared_mac: false,
            },
        );
        self.put(
            super::super::super::DAI_DEVICE_BINDINGS,
            &device_binding_key(CUSTOMER, dev(n), "site0000", address, start),
            &(),
        );
    }

    fn run(&self, now: i64) {
        self.store
            .find_dai_duplicate_candidates(CUSTOMER, now)
            .unwrap();
    }

    fn read(&self, now: i64) -> Vec<DaiDuplicateCandidate> {
        let page = self
            .store
            .dai_duplicate_candidates(CUSTOMER, true, &all(), now)
            .unwrap();
        assert_eq!(page.total, page.rows.len());
        page.rows
    }

    /// Returns every stored pair, by its ids.
    fn pairs(&self) -> Vec<Pair> {
        let mut pairs: Vec<Pair> = self
            .read(NOW)
            .iter()
            .map(|pair| {
                assert_eq!(pair.state == State::Dismissed, pair.dismissed_at.is_some());
                assert!(pair.first.device.device < pair.second.device.device);
                (
                    pair.first.device.device.as_u128(),
                    pair.second.device.device.as_u128(),
                    pair.first_raised,
                    pair.dismissed_at,
                )
            })
            .collect();
        pairs.sort_unstable();
        pairs
    }

    fn dismiss(&self, a: u128, b: u128, now: i64) -> anyhow::Result<()> {
        self.store
            .dismiss_dai_duplicate_candidate(CUSTOMER, dev(a), dev(b), now)
    }

    fn refused(&self, a: u128, b: u128) -> Refusal {
        *self
            .dismiss(a, b, NOW)
            .unwrap_err()
            .downcast_ref()
            .expect("a refusal")
    }

    fn absorb(&self, survivor: u128, others: &[u128]) {
        merge_in(self.db(), survivor, others);
    }
}

// ---- Which pairs ----

#[test]
fn names_are_compared_by_source_case_and_mdns_suffix() {
    use NameSource::{Dhcp, DnsCanonical, DnsPtr, DnsQuery, Llmnr, Mdns, Nbns, Operator};
    let f = setup();
    // The names of case n differ from those of every other one by a digit.
    let cases = [
        (Dhcp, "Laptop#", Mdns, "laptop#.local", true),
        (Mdns, "LAPTOP#.LOCAL", Nbns, "laptop#", true),
        (Nbns, "PC#", Dhcp, "pc#", true),
        (Dhcp, "STRASSE#", Mdns, "straße#.local", true),
        (Mdns, "a#.local.local", Dhcp, "a#.local", true),
        (Mdns, "b#", Dhcp, "b#", true),
        (Dhcp, "c#.local", Dhcp, "c#", false),
        (Dhcp, "d#", Dhcp, "e#", false),
        (Dhcp, "g#", DnsQuery, "g#", false),
        (Dhcp, "g#", DnsCanonical, "g#", false),
        (Dhcp, "g#", DnsPtr, "g#", false),
        (Dhcp, "g#", Llmnr, "g#", false),
        (Dhcp, "g#", Operator, "g#", false),
        (Operator, "g#", Operator, "g#", false),
        // Nothing is left of either.
        (Mdns, ".local", Mdns, ".LOCAL", false),
    ];
    let mut expected = Vec::new();
    for (case, (a_source, a, b_source, b, paired)) in (0_u128..).zip(cases) {
        let (first, second) = (2 * case + 1, 2 * case + 2);
        let digit = case.to_string();
        let (a, b) = (a.replace('#', &digit), b.replace('#', &digit));
        f.device_of(CUSTOMER, first, &[(a_source, &a)], Some(NOON));
        f.device_of(CUSTOMER, second, &[(b_source, &b)], Some(NOON));
        if paired {
            expected.push(open(first, second, NOW));
        }
    }
    f.run(NOW);
    assert_eq!(f.pairs(), expected);
}

#[test]
fn a_name_pairs_up_to_three_devices() {
    let f = setup();
    // A device with the name from two sources is one device.
    f.device_of(
        CUSTOMER,
        2,
        &[(NameSource::Dhcp, "pc"), (NameSource::Mdns, "PC.local")],
        Some(NOON),
    );
    f.named(1, &["pc"]);
    f.run(NOW);
    assert_eq!(f.pairs(), [open(1, 2, NOW)]);

    f.named(3, &["pc", "own"]);
    f.run(NOW + 1);
    let three = [open(1, 2, NOW), open(1, 3, NOW + 1), open(2, 3, NOW + 1)];
    assert_eq!(f.pairs(), three);

    // A fourth one makes it common, also if ignored or hidden. The pair with
    // another shared name stays.
    f.named(1, &["pc", "own"]);
    for state in 0..3 {
        f.named(4, &["pc"]);
        match state {
            1 => f.set_device_state(4, Some(DaiVerdict::Ignored), None),
            2 => f.set_device_state(4, None, Some(DaiActivityChange::Hidden)),
            _ => {}
        }
        f.run(NOW + 2);
        assert_eq!(f.pairs(), [open(1, 3, NOW + 1)], "{state}");
        f.named(4, &[]);
        f.run(NOW + 3);
        assert_eq!(f.pairs().len(), 3);
    }
}

#[test]
fn ignored_and_hidden_devices_are_in_no_pair() {
    for ignored in [true, false] {
        let f = setup();
        let off = |f: &Fixture| {
            if ignored {
                f.set_device_state(2, Some(DaiVerdict::Ignored), None);
            } else {
                f.set_device_state(2, None, Some(DaiActivityChange::Hidden));
            }
        };
        f.named(1, &["pc"]);
        f.named(2, &["pc"]);
        off(&f);
        f.run(NOW);
        assert_eq!(f.pairs(), []);
        f.set_device_state(
            2,
            Some(DaiVerdict::Confirmed),
            Some(DaiActivityChange::Active),
        );
        f.run(NOW + 1);
        assert_eq!(f.pairs(), [open(1, 2, NOW + 1)]);
        off(&f);
        f.run(NOW + 2);
        assert_eq!(f.pairs(), []);
        // It counts from the run that raises it again.
        f.set_device_state(
            2,
            Some(DaiVerdict::Observed),
            Some(DaiActivityChange::Active),
        );
        f.run(NOW + 3);
        assert_eq!(f.pairs(), [open(1, 2, NOW + 3)]);
    }

    // A device not seen any more is paired.
    let f = setup();
    f.named(1, &["pc"]);
    f.named(2, &["pc"]);
    let mut row = f.device(dev(1));
    row.activity = Activity::NotSeen;
    f.put(
        super::super::super::DAI_DEVICES,
        &device_key(CUSTOMER, dev(1)),
        &row,
    );
    f.run(NOW);
    assert_eq!(f.pairs(), [open(1, 2, NOW)]);
}

#[test]
fn os_families_must_not_differ() {
    use DaiOsFamily::{Linux, Windows};
    let f = setup();
    let cases = [
        ((Some(Linux), false), (Some(Linux), false), true),
        ((Some(Linux), false), (Some(Windows), false), false),
        ((Some(Linux), false), (None, false), true),
        ((None, false), (None, false), true),
        ((None, true), (Some(Windows), false), true),
        ((None, true), (None, true), true),
    ];
    let mut expected = Vec::new();
    for (case, (a, b, paired)) in (0_u128..).zip(cases) {
        let (first, second) = (2 * case + 1, 2 * case + 2);
        let name = format!("pc{case}");
        f.named(first, &[&name]);
        f.named(second, &[&name]);
        f.os(first, a.0, a.1);
        f.os(second, b.0, b.1);
        if paired {
            expected.push(open(first, second, NOW));
        }
    }
    f.run(NOW);
    assert_eq!(f.pairs(), expected);
    // A family that comes to differ ends an open pair.
    f.os(4 * 2, Some(Linux), false);
    f.os(4 * 2 - 1, Some(Windows), false);
    f.run(NOW);
    expected.retain(|pair| pair.0 != 7);
    assert_eq!(f.pairs(), expected);
}

#[test]
fn a_shared_fingerprint_is_only_more_evidence() {
    let f = setup();
    let evidence = |f: &Fixture| -> Vec<_> {
        f.read(NOW)
            .into_iter()
            .map(|pair| (pair.first_raised, Vec::from_iter(pair.evidence)))
            .collect()
    };
    f.named(1, &["one"]);
    f.named(2, &["two"]);
    f.dhcp(1, &[1, 3, 6]);
    f.dhcp(2, &[1, 3, 6]);
    f.run(NOW);
    assert_eq!(evidence(&f), []);

    // The same name, and other fingerprints.
    f.named(1, &["pc"]);
    f.named(3, &["pc"]);
    f.dhcp(3, &[6, 3, 1]);
    f.run(NOW);
    assert_eq!(evidence(&f), [(NOW, vec![Evidence::SameName])]);
    assert_eq!(f.read(NOW)[0].shared_fingerprints, []);

    // One of two is the same, whatever the MAC.
    f.dhcp(3, &[1, 3, 6]);
    f.run(NOW + 1);
    assert_eq!(
        evidence(&f),
        [(NOW, vec![Evidence::SameName, Evidence::SameFingerprint])]
    );
    let shared = f.read(NOW).remove(0).shared_fingerprints;
    assert_eq!(shared.len(), 1);
    assert_eq!(
        shared[0].fingerprint,
        serde_json::json!({"param_req_list": [1, 3, 6], "class_id": "MSFT 5.0"})
    );

    // It goes with the MAC.
    let mut row = f.device(dev(3));
    row.identifiers.clear();
    f.put(
        super::super::super::DAI_DEVICES,
        &device_key(CUSTOMER, dev(3)),
        &row,
    );
    f.run(NOW + 2);
    assert_eq!(evidence(&f), [(NOW, vec![Evidence::SameName])]);
}

// ---- Runs ----

#[test]
fn a_run_changes_only_the_pairs_and_a_second_one_nothing() {
    let f = setup();
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    let others = |f: &Fixture| -> Vec<_> {
        [
            super::super::super::DAI_DEVICES,
            super::super::super::DAI_DEVICE_CHANGES,
            super::super::super::DAI_CHANGE_FEED,
            super::super::super::DAI_CHANGE_FEED_HEADS,
        ]
        .into_iter()
        .map(|family| f.rows(family))
        .collect()
    };
    let before = others(&f);
    f.run(NOW);
    f.dismiss(1, 2, NOW).unwrap();
    let sequence = f.db().latest_sequence_number();
    f.run(NOW + DAY);
    f.dismiss(2, 1, NOW + DAY).unwrap();
    assert_eq!(f.db().latest_sequence_number(), sequence);
    assert_eq!(others(&f), before);
    assert_eq!(f.pairs().len(), 3);
}

#[test]
fn a_run_does_nothing_with_identification_off() {
    let f = setup();
    f.named(1, &["pc"]);
    f.named(2, &["pc"]);
    f.named(3, &["gone"]);
    f.named(4, &["gone"]);
    f.run(NOW);
    f.named(4, &[]);
    f.named(5, &["pc"]);
    f.update_settings(|settings| settings.device_account_identification = false);
    f.run(NOW + 1);
    assert_eq!(f.pairs(), [open(1, 2, NOW), open(3, 4, NOW)]);
    f.update_settings(|settings| settings.device_account_identification = true);
    f.run(NOW + 1);
    assert_eq!(
        f.pairs(),
        [open(1, 2, NOW), open(1, 5, NOW + 1), open(2, 5, NOW + 1)]
    );
    // A customer never configured has it off.
    f.store.find_dai_duplicate_candidates(OTHER, NOW).unwrap();
    assert_eq!(f.count(FAMILY), 3);
}

#[test]
fn the_most_recently_seen_thousand_pairs_stay_open() {
    let f = setup();
    // Pair n is devices 2n and 2n + 1; the larger one was seen last.
    let pair = |n: u128, last_seen: i64| {
        let name = format!("pc{n}");
        for (device, seen) in [(2 * n, NOON), (2 * n + 1, last_seen)] {
            f.device_of(CUSTOMER, device, &[(NameSource::Dhcp, &name)], Some(seen));
        }
    };
    let open_pairs = |f: &Fixture| -> Vec<u128> {
        f.pairs()
            .into_iter()
            .filter(|pair| pair.3.is_none())
            .map(|pair| pair.0 / 2)
            .collect()
    };
    for n in 1..=1_000 {
        pair(n, m(10));
    }
    f.run(NOW);
    assert_eq!(open_pairs(&f), Vec::from_iter(1..=1_000));

    // Of equally recent ones the largest ids go.
    pair(1_001, m(10));
    f.run(NOW);
    assert_eq!(open_pairs(&f), Vec::from_iter(1..=1_000));
    // A more recent one takes its place, and one seen earlier has none.
    pair(1_001, m(11));
    pair(1, m(9));
    f.run(NOW);
    assert_eq!(open_pairs(&f), Vec::from_iter(2..=1_001));

    // A dismissed one takes no place.
    f.dismiss(4, 5, NOW).unwrap();
    f.run(NOW);
    assert_eq!(
        open_pairs(&f),
        Vec::from_iter([1].into_iter().chain(3..=1_001))
    );
    assert_eq!(f.count(FAMILY), 1_001);
}

#[test]
fn the_limit_covers_the_pairs_of_leases_too() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    // Their MACs are others than those of the leases.
    let pairs = |last_seen: i64| {
        for n in 1_001..=2_000 {
            let name = format!("pc{n}");
            for device in [2 * n, 2 * n + 1] {
                let names = [(NameSource::Dhcp, name.as_str())];
                f.device_of(CUSTOMER, device, &names, Some(last_seen));
            }
        }
    };
    pairs(m(10));
    // Two leases of one DUID, each by another MAC.
    for (time, n) in [(0, 201), (20, 202)] {
        let mut reply = super::kind_tests::dhcpv6(m(time), "fd00::1", None);
        if let DaiObservationBody::Dhcpv6Lease {
            msg,
            duid_mac,
            iaid,
            valid_lifetime,
            ..
        } = &mut reply
        {
            *msg = review_protocol::types::DaiDhcpv6Msg::Reply;
            *duid_mac = None;
            *iaid = u32::from(n);
            *valid_lifetime = 3_600;
        }
        f.observed(A, &reply, m(time), m(time));
        let claimed = review_protocol::types::DaiNeighborClaim::Claimed;
        let seen = super::ndp_tests::ndp(n, "fd00::1", claimed);
        f.observed(A, &seen, m(time + 1), m(time + 1));
    }
    let by_lease = || {
        let evidence = BTreeSet::from([Evidence::SameDhcpv6Lease]);
        let found = f.read(NOW);
        let count = found
            .iter()
            .filter(|pair| pair.evidence == evidence)
            .count();
        (count, found.len())
    };
    // It was seen later than all others, and then earlier.
    f.run(NOW);
    assert_eq!(by_lease(), (1, 1_000));
    pairs(m(30));
    f.run(NOW);
    assert_eq!(by_lease(), (0, 1_000));
}

#[test]
fn an_interrupted_run_is_done_by_the_next() {
    let f = setup();
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    set_before_commit_hook(Box::new(|_| panic!("interrupted")));
    let run = std::panic::AssertUnwindSafe(|| f.run(NOW));
    std::panic::catch_unwind(run).unwrap_err();
    assert_eq!(f.pairs(), []);
    f.run(NOW + 1);
    assert_eq!(f.pairs().len(), 3);
}

// ---- Dismissing and retention ----

#[test]
fn a_dismissed_pair_is_not_raised_until_retention_deletes_it() {
    let f = setup();
    f.named(1, &["pc"]);
    f.named(2, &["pc"]);
    f.named(3, &["other"]);
    f.run(NOW);
    assert_eq!(f.refused(1, 3), Refusal::NotFound);
    assert_eq!(f.refused(1, 99), Refusal::NotFound);
    assert_eq!(f.refused(99, 99), Refusal::NotFound);
    assert_eq!(f.refused(1, 1), Refusal::SameDevice);
    let error = f
        .store
        .dismiss_dai_duplicate_candidate(OTHER, dev(1), dev(2), NOW)
        .unwrap_err();
    assert_eq!(error.downcast_ref(), Some(&Refusal::NotFound));
    assert_eq!(f.pairs(), [open(1, 2, NOW)]);

    // In either order; a second time changes nothing.
    f.dismiss(2, 1, NOW + 1).unwrap();
    f.dismiss(1, 2, NOW + 2).unwrap();
    let dismissed = [(1, 2, NOW, Some(NOW + 1))];
    assert_eq!(f.pairs(), dismissed);
    f.run(NOW + 3);
    f.named(2, &["changed"]);
    f.run(NOW + 3);
    f.named(2, &["pc"]);
    f.dhcp(1, &[1]);
    f.dhcp(2, &[1]);
    f.run(NOW + 3);
    assert_eq!(f.pairs(), dismissed);

    let expiry = NOW + 1 + 365 * DAY;
    f.dai().retain_duplicate_candidates(expiry).unwrap();
    f.run(expiry);
    assert_eq!(f.pairs(), dismissed);
    f.dai().retain_duplicate_candidates(expiry + 1).unwrap();
    assert_eq!(f.pairs(), []);
    f.run(expiry + 1);
    assert_eq!(f.pairs(), [open(1, 2, expiry + 1)]);
    // An open one has no age limit, and the public retention applies both.
    f.dai()
        .retain_duplicate_candidates(expiry + 1_000 * DAY)
        .unwrap();
    assert_eq!(f.pairs().len(), 1);
    f.dismiss(1, 2, NOW).unwrap();
    f.retention(NOW + 366 * DAY);
    assert_eq!(f.pairs(), []);
}

// ---- Merges ----

#[test]
fn dismissing_before_and_after_a_merge_is_the_same() {
    let [before, after] = [true, false].map(|first| {
        let f = setup();
        for n in 1..=3 {
            f.named(n, &["pc"]);
        }
        f.run(NOW);
        if first {
            f.dismiss(1, 2, NOW + 1).unwrap();
        }
        f.absorb(3, &[2]);
        // The old id names the survivor from now on.
        assert_eq!(f.refused(2, 3), Refusal::SameDevice);
        f.dismiss(2, 1, NOW + 1).unwrap();
        f.run(NOW + 2);
        f.rows(FAMILY)
    });
    assert_eq!(before.len(), 1);
    assert_eq!(before, after);
}

#[test]
fn a_merge_moves_and_joins_pairs() {
    // The times of the pairs of 5 with the survivor 3 and the absorbed 4:
    // (raised, dismissed), or no pair; and what is left.
    let cases = [
        (None, Some((1, None)), (1, None)),
        (None, Some((1, Some(7))), (1, Some(7))),
        (Some((1, None)), None, (1, None)),
        (Some((1, None)), Some((2, None)), (1, None)),
        (Some((2, None)), Some((1, None)), (1, None)),
        (Some((1, None)), Some((2, Some(7))), (2, Some(7))),
        (Some((2, Some(7))), Some((1, None)), (2, Some(7))),
        (Some((1, Some(8))), Some((2, Some(7))), (1, Some(8))),
        (Some((1, Some(7))), Some((2, Some(8))), (2, Some(8))),
    ];
    for (with_survivor, with_absorbed, left) in cases {
        let f = setup();
        for (n, stored) in [(3, with_survivor), (4, with_absorbed)] {
            let Some((raised, dismissed)) = stored else {
                f.named(n, &[]);
                continue;
            };
            // Only this device and 5 share a name in this run.
            f.named(3, &[]);
            f.named(4, &[]);
            f.named(n, &["pc"]);
            f.named(5, &["pc"]);
            // Keep the other row, which this run would end.
            let kept = f.rows(FAMILY);
            f.run(NOW + raised);
            for (key, value) in kept {
                f.db()
                    .put_cf(f.db().cf_handle(FAMILY).unwrap(), key, value)
                    .unwrap();
            }
            if let Some(at) = dismissed {
                f.dismiss(n, 5, NOW + at).unwrap();
            }
        }
        f.absorb(3, &[4]);
        let expected = (3, 5, NOW + left.0, left.1.map(|at| NOW + at));
        assert_eq!(f.pairs(), [expected], "{with_survivor:?} {with_absorbed:?}");
    }
}

#[test]
fn a_merge_deletes_the_pairs_it_makes_one_device() {
    let f = setup();
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    f.named(4, &["else"]);
    f.named(5, &["else"]);
    f.run(NOW);
    f.dismiss(1, 2, NOW).unwrap();
    // A refused merge changes no pair.
    let before = f.rows(FAMILY);
    f.dai()
        .merge_devices(
            CUSTOMER,
            dev(1),
            &[dev(2), dev(1)],
            &DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap_err();
    assert_eq!(f.rows(FAMILY), before);
    // The survivor and an absorbed one, dismissed; two absorbed ones; and
    // others.
    f.absorb(1, &[2, 3]);
    assert_eq!(f.pairs(), [open(4, 5, NOW)]);
}

#[test]
fn a_merge_updates_pairs_and_conflicts_together() {
    let f = setup();
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    f.run(NOW);
    f.dismiss(2, 3, NOW + 1).unwrap();
    let account = |name: &str| Identifier {
        kind: IdentifierKind::MachineAccount,
        value: name.to_string(),
    };
    let (gone, kept) = (account("gone$@example"), account("kept$@example"));
    f.dai()
        .write_operation(|txn| {
            for (id, devices) in [(&gone, [1, 2]), (&kept, [2, 3])] {
                f.dai()
                    .record_conflict(txn, CUSTOMER, id, devices.map(dev), (NOON, NOON), NOW)?;
            }
            Ok(())
        })
        .unwrap();

    f.absorb(1, &[2]);

    // The two rows of 3 are one, dismissed, and that of 1 and 2 is gone.
    assert_eq!(f.pairs(), [(1, 3, NOW, Some(NOW + 1))]);
    let conflicts = f.rows(super::super::super::DAI_CONFLICTS);
    let [(key, value)] = conflicts.as_slice() else {
        panic!("one conflict is left");
    };
    assert_eq!(**key, *identifier_key(CUSTOMER, &kept));
    let row: ConflictRow = crate::tables::deserialize(value).unwrap();
    assert_eq!(row.devices, [1, 3].map(dev).into());
    assert_eq!((row.version, row.state), (2, DaiConflictState::Open));
}

// ---- Races ----

#[test]
fn a_dismissal_during_a_run_is_kept() {
    for before_commit in [false, true] {
        let f = setup();
        f.named(1, &["pc"]);
        f.named(2, &["pc"]);
        f.run(NOW);
        // The run is to delete the pair.
        f.named(2, &[]);
        let hook: TestHook = Box::new(|db| {
            open_dai(db)
                .dismiss_duplicate_candidate(CUSTOMER, dev(1), dev(2), NOW + 1)
                .unwrap();
        });
        if before_commit {
            set_before_commit_hook(hook);
        } else {
            set_computed_hook(hook);
        }
        f.run(NOW + 2);
        assert_eq!(f.pairs(), [(1, 2, NOW, Some(NOW + 1))], "{before_commit}");
    }

    // A run during a dismissal.
    let f = setup();
    f.named(1, &["pc"]);
    f.named(2, &["pc"]);
    f.run(NOW);
    f.named(2, &[]);
    set_before_operation_commit_hook(Box::new(|db| run_in(db, NOW + 1)));
    assert_eq!(f.refused(1, 2), Refusal::NotFound);
    assert_eq!(f.pairs(), []);
}

#[test]
fn a_merge_during_a_run_leaves_no_absorbed_device() {
    // By where the merge or the run runs inside the other one.
    for place in 0..3 {
        let f = setup();
        for n in 1..=3 {
            f.named(n, &["pc"]);
        }
        match place {
            0 => set_computed_hook(Box::new(|db| merge_in(db, 3, &[1]))),
            1 => set_before_commit_hook(Box::new(|db| merge_in(db, 3, &[1]))),
            _ => set_before_operation_commit_hook(Box::new(|db| run_in(db, NOW))),
        }
        if place < 2 {
            f.run(NOW);
        } else {
            f.absorb(3, &[1]);
        }
        assert_eq!(f.pairs(), [open(2, 3, NOW)], "{place}");
    }
}

#[test]
fn a_run_sees_a_merge_that_left_the_row_it_deletes_as_it_was() {
    let f = setup();
    f.named(1, &["old"]);
    f.named(3, &["old", "new"]);
    f.run(NOW);
    // 1 and 3 no longer share a name; 2 and 3 do.
    f.named(1, &[]);
    f.named(2, &["new"]);
    // The merge moves no pair, and makes 1 share the name after all.
    let before = f.rows(FAMILY);
    set_computed_hook(Box::new(|db| merge_in(db, 1, &[2])));
    f.run(NOW + 1);
    assert_eq!(f.pairs(), [open(1, 3, NOW)]);
    assert_eq!(f.rows(FAMILY), before);
}

#[test]
fn a_run_during_a_run_leaves_no_outdated_pair() {
    for before_commit in [false, true] {
        let f = setup();
        for n in 1..=2 {
            f.named(n, &["pc"]);
        }
        for n in 3..=4 {
            f.named(n, &["else"]);
            f.set_device_state(n, Some(DaiVerdict::Ignored), None);
        }
        // The outer run is to add only (1, 2); the inner one, after a change
        // of the devices, only (3, 4).
        let hook: TestHook = Box::new(|db| {
            let dai = open_dai(db);
            for (n, verdict) in [
                (1, DaiVerdict::Ignored),
                (3, DaiVerdict::Observed),
                (4, DaiVerdict::Observed),
            ] {
                dai.set_device_states(CUSTOMER, &[dev(n)], Some(verdict), None, &NOW)
                    .unwrap();
            }
            run_in(db, NOW + 1);
        });
        if before_commit {
            set_before_commit_hook(hook);
        } else {
            set_computed_hook(hook);
        }
        f.run(NOW);
        assert_eq!(f.pairs(), [open(3, 4, NOW + 1)], "{before_commit}");
    }
}

#[test]
fn a_change_of_a_device_during_a_run_does_not_repeat_it() {
    let f = setup();
    f.named(1, &["pc"]);
    f.named(2, &["pc"]);
    set_computed_hook(Box::new(|db| {
        open_dai(db)
            .set_device_states(CUSTOMER, &[dev(1)], Some(DaiVerdict::Ignored), None, &NOW)
            .unwrap();
    }));
    f.run(NOW);
    // As if the change came after the run.
    assert_eq!(f.pairs(), [open(1, 2, NOW)]);
    f.run(NOW);
    assert_eq!(f.pairs(), []);
}

#[test]
fn a_customer_deletion_leaves_no_pair() {
    for place in 0..3 {
        let f = setup();
        f.store.ensure_default_site(OTHER).unwrap();
        let settings = f.store.dai_settings(CUSTOMER).unwrap();
        f.put(
            super::super::super::DAI_CUSTOMER_SETTINGS,
            &customer_key(OTHER),
            &settings,
        );
        for customer in [CUSTOMER, OTHER] {
            for n in 1..=2 {
                f.device_of(customer, n, &[(NameSource::Dhcp, "pc")], Some(NOON));
            }
        }
        f.store.find_dai_duplicate_candidates(OTHER, NOW).unwrap();
        let other = f.rows_of(FAMILY, OTHER);
        assert_eq!(other.len(), 1);
        let delete: TestHook = Box::new(|db| open_dai(db).delete_customer(CUSTOMER, &[]).unwrap());
        match place {
            0 => {}
            1 => set_computed_hook(delete),
            _ => set_before_commit_hook(delete),
        }
        f.run(NOW);
        if place == 0 {
            assert_eq!(f.count(FAMILY), 2);
            f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        }
        assert_eq!(f.rows_of(FAMILY, CUSTOMER), []);
        assert_eq!(f.rows_of(FAMILY, OTHER), other);
        f.run(NOW);
        assert_eq!(f.count(FAMILY), 1);
    }
}

// ---- Reads ----

/// The start, last strong evidence and end of each binding of a device.
type Spans<'a> = &'a [(i64, i64, Option<i64>)];

#[test]
fn seen_together_needs_a_moment_in_an_observed_span_of_both() {
    let now = NOON + 100 * DAY;
    let oldest = now - 30 * DAY;
    let h = |hours: i64| now - 10 * DAY + hours * HOUR;
    let cases: [(&str, Spans, Spans, bool); 12] = [
        (
            "overlap",
            &[(h(0), h(5), None)],
            &[(h(4), h(9), None)],
            true,
        ),
        (
            "a replaced card still bound",
            &[(h(0), h(5), None)],
            &[(h(6), h(9), None)],
            false,
        ),
        (
            "one moment",
            &[(h(0), h(5), None)],
            &[(h(5), h(5), None)],
            true,
        ),
        (
            "ended before its last evidence",
            &[(h(0), h(5), Some(h(3)))],
            &[(h(4), h(9), None)],
            false,
        ),
        (
            "one address passed on",
            &[(h(0), h(5), Some(h(3)))],
            &[(h(3), h(9), None)],
            false,
        ),
        (
            "an end after the last evidence",
            &[(h(0), h(2), Some(h(5)))],
            &[(h(3), h(9), None)],
            false,
        ),
        (
            "the second spans",
            &[(h(0), h(1), None), (h(20), h(30), None)],
            &[(h(5), h(6), None), (h(25), h(26), None)],
            true,
        ),
        (
            "30 days ago",
            &[(oldest - DAY, oldest, None)],
            &[(oldest - DAY, oldest, None)],
            true,
        ),
        (
            "more than 30 days ago",
            &[(oldest - DAY, oldest - 1, None)],
            &[(oldest - DAY, now, None)],
            false,
        ),
        (
            "after the read",
            &[(now + 1, now + 9, None)],
            &[(now + 1, now + 9, None)],
            false,
        ),
        ("one without bindings", &[(h(0), h(5), None)], &[], false),
        ("both without bindings", &[], &[], false),
    ];
    let f = setup();
    for (case, (label, first, second, _)) in (0_u128..).zip(&cases) {
        let mut address = 0;
        for (n, spans) in [(2 * case + 1, first), (2 * case + 2, second)] {
            f.named(n, &[label]);
            for (start, last, end) in *spans {
                address += 1;
                f.bind(n, &format!("10.0.{case}.{address}"), *start, *last, *end);
            }
        }
    }
    f.run(now);
    let read = f.read(now);
    assert_eq!(read.len(), cases.len());
    for (pair, (label, _, _, together)) in read.iter().zip(&cases) {
        assert_eq!(pair.shared_names[0].name, *label);
        assert_eq!(pair.seen_together, *together, "{label}");
    }
}

#[test]
fn pages_return_each_pair_once_from_one_snapshot() {
    let f = setup();
    let page = |include_dismissed, from, direction, limit| -> DaiPage<DaiDuplicateCandidate> {
        let request = DaiPageRequest {
            from,
            direction,
            limit,
        };
        f.store
            .dai_duplicate_candidates(CUSTOMER, include_dismissed, &request, NOW)
            .unwrap()
    };
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    f.run(NOW);
    f.named(4, &["else"]);
    f.named(5, &["else"]);
    f.run(NOW + 1);
    f.dismiss(1, 3, NOW + 1).unwrap();

    for (include_dismissed, expected) in [
        (true, vec![(4, 5), (1, 2), (1, 3), (2, 3)]),
        (false, vec![(4, 5), (1, 2), (2, 3)]),
    ] {
        for direction in [DaiPageDirection::Forward, DaiPageDirection::Backward] {
            let mut found = Vec::new();
            let mut from = None;
            loop {
                let read = page(include_dismissed, from, direction, 1);
                assert_eq!(read.total, expected.len());
                from = read.rows.first().map(key_of);
                found.extend(read.rows.iter().map(|pair| {
                    (
                        pair.first.device.device.as_u128(),
                        pair.second.device.device.as_u128(),
                    )
                }));
                if !read.has_more {
                    break;
                }
            }
            if direction == DaiPageDirection::Backward {
                found.reverse();
            }
            assert_eq!(found, expected);
        }
    }

    // What changes during a read is not in it.
    set_after_read_snapshot_hook(Box::new(|db| merge_in(db, 1, &[2, 3])));
    let read = page(true, None, DaiPageDirection::Forward, 10);
    assert_eq!(read.total, 4);
    assert!(read.rows.iter().all(|pair| pair.shared_names.len() == 1));
    assert_eq!(page(true, None, DaiPageDirection::Forward, 10).total, 1);
}

#[test]
fn a_read_agrees_with_the_device_details() {
    let f = setup();
    let ack = |minute, addr, n, name| Lease {
        hostname: Some(name),
        secs: Some(86_400),
        ..Lease::ack(m(minute), addr, n)
    };
    let mdns = DaiObservationBody::MdnsAdvert {
        ip: ip("10.0.0.2"),
        host: "laptop.local".to_string(),
        services: Vec::new(),
        txt: Vec::new(),
    };
    // Observed, a wired and a wireless card in use at the same time.
    f.applied(A, &ack(0, "10.0.0.1", 1, "Laptop"));
    f.applied(A, &ack(5, "10.0.0.2", 2, "LAPTOP"));
    f.observed(A, &mdns, m(6), m(6));
    f.observed(A, &verified("10.0.0.2", "laptop$"), m(6), m(6));
    f.applied(A, &ack(10, "10.0.0.1", 1, "common"));
    f.applied(A, &ack(10, "10.0.0.2", 2, "common"));
    for n in 3..=4 {
        f.applied(
            A,
            &ack(
                10,
                ["10.0.0.3", "10.0.0.4"][n - 3],
                u8::try_from(n).unwrap(),
                "common",
            ),
        );
    }
    for n in 1..=2 {
        f.observed(A, &dhcp_body(n, &[1, 3]), m(11), m(11));
    }
    f.run(NOW);
    let mut read = f.read(NOW);
    assert_eq!(read.len(), 1);
    let pair = read.remove(0);
    assert_eq!(
        Vec::from_iter(pair.evidence.iter().copied()),
        [Evidence::SameName, Evidence::SameFingerprint]
    );
    assert!(pair.seen_together);
    let names: Vec<&str> = pair.shared_names.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["common", "laptop"]);
    let mut spellings = 0;
    for (side, is_first) in [(&pair.first, true), (&pair.second, false)] {
        let detail = f
            .store
            .dai_device(CUSTOMER, side.device.device, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(side.device.representative_name, detail.representative_name);
        assert_eq!(side.device.current_ips.len(), 1);
        assert_eq!(side.device.current_ips[0].ip, detail.ip_history[0].ip);
        let identifiers: Vec<_> = detail
            .identifiers
            .into_iter()
            .map(|i| i.identifier)
            .collect();
        assert_eq!(side.identifiers, identifiers);
        let shared: Vec<_> = pair
            .shared_names
            .iter()
            .flat_map(|name| if is_first { &name.first } else { &name.second })
            .collect();
        assert_eq!(shared.len(), detail.names.len());
        assert!(detail.names.iter().all(|name| shared.contains(&name)));
        spellings += shared.len();
        assert_eq!(detail.dhcp_fingerprints.len(), 1);
    }
    // "Laptop"; "LAPTOP" and "laptop.local"; and "common" twice.
    assert_eq!(spellings, 5);
    assert_eq!(pair.shared_fingerprints.len(), 1);

    // Without a name in common it is returned until the next run.
    let mut row = f.device(pair.first.device.device);
    row.names.clear();
    f.put(
        super::super::super::DAI_DEVICES,
        &device_key(CUSTOMER, pair.first.device.device),
        &row,
    );
    let stale = f.read(NOW).remove(0);
    assert_eq!(stale.shared_names, []);
    assert_eq!(stale.evidence, pair.evidence);
    f.run(NOW + 1);
    // Three devices are left with "common", so it pairs them now.
    let read = f.read(NOW);
    assert_eq!(read.len(), 3);
    let cleared = pair.first.device.device;
    assert!(read.iter().all(|pair| {
        ![&pair.first, &pair.second]
            .map(|side| side.device.device)
            .contains(&cleared)
    }));
}

#[test]
fn a_replaced_card_is_not_seen_together() {
    let f = setup();
    let ack = |minute, addr, n| Lease {
        hostname: Some("laptop"),
        secs: Some(86_400),
        ..Lease::ack(m(minute), addr, n)
    };
    f.applied(A, &ack(0, "10.0.0.1", 1));
    f.applied(A, &ack(10, "10.0.0.1", 1));
    f.applied(A, &ack(20, "10.0.0.2", 2));
    f.run(NOW);
    let pair = f.read(NOW).remove(0);
    // Both addresses are bound now.
    assert_eq!(pair.first.device.current_ips.len(), 1);
    assert_eq!(pair.second.device.current_ips.len(), 1);
    assert!(!pair.seen_together);
    // The old card is used again.
    f.applied(A, &ack(30, "10.0.0.1", 1));
    assert!(f.read(NOW).remove(0).seen_together);
}

#[test]
fn pairs_survive_a_backup_and_online_restore() {
    let f = setup();
    for n in 1..=3 {
        f.named(n, &["pc"]);
    }
    f.run(NOW);
    f.dismiss(1, 2, NOW).unwrap();
    let expected = f.read(NOW);
    let Fixture {
        store,
        _permit,
        dirs: _dirs,
    } = f;
    let store = std::sync::Arc::new(std::sync::RwLock::new(Rc::try_unwrap(store).ok().unwrap()));
    let read = || {
        let store = store.read().unwrap();
        store
            .dai_duplicate_candidates(CUSTOMER, true, &all(), NOW)
            .unwrap()
            .rows
    };
    crate::backup::create(&store, true, 2).unwrap();
    store
        .read()
        .unwrap()
        .delete_dai_customer(CUSTOMER, &[])
        .unwrap();
    assert_eq!(read(), []);
    store.write().unwrap().restore_from_backup(1).unwrap();
    assert_eq!(read(), expected);
}
