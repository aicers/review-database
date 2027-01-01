//! Tests of what the reads make of the slots of which observations were left out:
//! the answers of a resolve and the collection status.

use super::super::super::cut_slot::{CutSlotRow, cut_slot_key};
use super::super::super::snapshot_reads;
use super::channel_tests::{channel, move_a_away};
use super::storage_tests::{INTEGRATED, STORAGE, set_agents};
use super::*;
use crate::{DAI_CUT_SLOTS_MAX_ENTRIES, DaiCertainty, DaiCollectionStatus, DaiCutSlots};

const SLOT: i64 = 5 * MINUTE;
const LEASES: (&str, Kind) = (A, Kind::DhcpLease);

/// Stores a cut slot of `customer`.
fn put_cut(
    f: &Fixture,
    customer: u32,
    (sensor, kind): (&str, Kind),
    slot: i64,
    (left_out, left_out_one_device): (u64, u64),
) {
    let row = CutSlotRow {
        left_out,
        left_out_one_device,
        counted_from: slot,
    };
    let key = cut_slot_key(customer, sensor, kind, slot);
    f.put(super::super::super::super::DAI_CUT_SLOTS, &key, &row);
}

/// Stores a slot of [`CUSTOMER`] with `left_out` observations left out.
pub(super) fn set_cut(f: &Fixture, pair: (&str, Kind), slot: i64, left_out: u64) {
    put_cut(f, CUSTOMER, pair, slot, (left_out, 0));
}

fn cause((sensor, kind): (&str, Kind), start: i64, end: i64, left_out: u64) -> DaiGapCause {
    DaiGapCause::ObservationsLeftOut {
        sensor: sensor.to_string(),
        kind,
        start,
        end,
        left_out,
    }
}

/// A store in which A and B have delivered all up to now, with the default site.
fn delivered() -> (Fixture, String) {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    for sensor in [A, B] {
        collecting(&f, sensor, NOW);
    }
    (f, default)
}

/// Returns `before` as a cut slot with `causes` makes it.
fn touched(before: &DaiResolveAnswer, causes: &[DaiGapCause]) -> DaiResolveAnswer {
    let mut after = before.clone();
    match before.kind {
        DaiSubjectKind::Device => after.certainty = Some(DaiCertainty::Low),
        DaiSubjectKind::Ip => after.kind = DaiSubjectKind::EvidenceGap,
        DaiSubjectKind::Ambiguous | DaiSubjectKind::EvidenceGap => {}
    }
    let explanation = after.explanation.as_mut().unwrap();
    explanation.gap_causes.extend_from_slice(causes);
    after
}

#[test]
fn each_answer_in_a_cut_slot_is_as_sure_as_what_is_known() {
    let (f, default) = delivered();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    f.applied(A, &long_ack(m(0), "10.0.0.2", 2));
    f.applied(A, &long_ack(m(12), "10.0.0.2", 3));
    import(
        &f,
        CUSTOMER,
        import_row("fx", &[], &[(&default, "10.0.0.9")]),
    );
    let slot = m(10);
    // A device by a lease, one by a fixed address, and no device, at each time in and
    // around the slot, and over windows that end or begin in it.
    let times = [
        (slot - 1, slot - 1, false),
        (slot, slot, true),
        (slot + MINUTE, slot + MINUTE, true),
        (slot + SLOT - 1, slot + SLOT - 1, true),
        (slot + SLOT, slot + SLOT, false),
        (slot - MINUTE, slot - 1, false),
        (slot - MINUTE, slot, true),
        (slot - MINUTE, slot + SLOT + MINUTE, true),
        (slot + SLOT - 1, slot + SLOT, true),
        (slot + SLOT, slot + SLOT + 1, false),
        (i64::MIN, i64::MAX, true),
    ];
    let items: Vec<_> = ["10.0.0.1", "10.0.0.9", "10.0.0.50", "10.0.0.2"]
        .into_iter()
        .flat_map(|addr| times.map(|(from, to, is_in)| (window(None, addr, from, to), is_in)))
        .collect();
    let answers = || -> Vec<_> {
        let items = items.iter();
        items.map(|(item, _)| answer(&f, item.clone())).collect()
    };
    let before = answers();
    let certain = answer(&f, at(None, "10.0.0.1", slot));
    assert_eq!(
        (certain.kind, certain.certainty),
        (DaiSubjectKind::Device, Some(DaiCertainty::High))
    );
    let ambiguous = answer(&f, window(None, "10.0.0.2", m(11), m(13)));
    assert_eq!(ambiguous.kind, DaiSubjectKind::Ambiguous);
    let unknown = answer(&f, at(None, "10.0.0.50", slot));
    assert_eq!(unknown.kind, DaiSubjectKind::Ip);

    // One that is about a single device changes nothing, nor one of a kind that
    // decides no gap, of a kind that is off, of another customer or of another slot.
    put_cut(&f, CUSTOMER, LEASES, slot, (0, 9));
    set_cut(&f, (A, Kind::DnsName), slot, 5);
    set_cut(&f, (A, Kind::NeighborDiscovery), slot, 5);
    set_cut(&f, (A, Kind::Ntlm), slot, 5);
    set_cut(&f, (A, Kind::RadiusSession), slot, 5);
    f.update_settings(|update| {
        update
            .observation_kinds
            .retain(|kind| *kind != Kind::RadiusSession);
    });
    put_cut(&f, OTHER, LEASES, slot, (5, 0));
    assert_eq!(answers(), before);

    set_cut(&f, LEASES, slot, 5);
    let causes = [cause(LEASES, slot, slot + SLOT, 5)];
    for ((after, before), (item, is_in)) in answers().iter().zip(&before).zip(&items) {
        if *is_in {
            assert_eq!(*after, touched(before, &causes), "{item:?}");
        } else {
            assert_eq!(after, before, "{item:?}");
        }
    }
    // Without an explanation too.
    for (addr, kind, certainty) in [
        ("10.0.0.1", DaiSubjectKind::Device, Some(DaiCertainty::Low)),
        ("10.0.0.50", DaiSubjectKind::EvidenceGap, None),
    ] {
        let options = crate::DaiResolveOptions::default();
        let items = [at(None, addr, slot)];
        let answers = f.store.dai_resolve(CUSTOMER, &items, options, NOW);
        let answer = answers.unwrap().remove(0).unwrap();
        assert_eq!((answer.kind, answer.certainty), (kind, certainty));
        assert_eq!(answer.explanation, None);
    }
}

#[test]
fn slots_that_follow_each_other_are_one_cause() {
    let (f, _) = delivered();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    for (slot, left_out) in [(m(0), 1), (m(5), 2), (m(10), 4), (m(20), 8), (m(25), 16)] {
        set_cut(&f, LEASES, slot, left_out);
    }
    // One without `left_out` in between is a break.
    put_cut(&f, CUSTOMER, LEASES, m(15), (0, 7));
    let kerberos = (A, Kind::Kerberos);
    set_cut(&f, kerberos, m(10), 32);
    let of_b = (B, Kind::DhcpLease);
    set_cut(&f, of_b, m(10), 64);
    assert_eq!(
        causes(&f, window(None, "10.0.0.1", m(7), m(22))),
        [
            cause(LEASES, m(5), m(15), 6),
            cause(LEASES, m(20), m(25), 8),
            cause(kerberos, m(10), m(15), 32),
            cause(of_b, m(10), m(15), 64),
        ]
    );
    assert_eq!(
        causes(&f, at(None, "10.0.0.1", m(12))),
        [
            cause(LEASES, m(10), m(15), 4),
            cause(kerberos, m(10), m(15), 32),
            cause(of_b, m(10), m(15), 64),
        ]
    );
}

#[test]
fn an_evidence_gap_stays_one_beside_a_cut_slot() {
    let (f, _) = delivered();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    set_gap(&f, A, Kind::DhcpLease, m(5), m(12));
    set_cut(&f, LEASES, m(10), 3);
    let skipped = DaiGapCause::SkippedByCatchup {
        sensor: A.to_string(),
        kind: Kind::DhcpLease,
        start: m(5),
        end: m(12),
    };
    let left_out = cause(LEASES, m(10), m(15), 3);
    for (time, kind, causes) in [
        (m(9), DaiSubjectKind::EvidenceGap, vec![skipped.clone()]),
        (
            m(11),
            DaiSubjectKind::EvidenceGap,
            vec![skipped, left_out.clone()],
        ),
        (m(12), DaiSubjectKind::Device, vec![left_out]),
    ] {
        let found = answer(&f, at(None, "10.0.0.1", time));
        assert_eq!(found.kind, kind);
        assert_eq!(found.subject, format!("dev:{}", f.owner(1)));
        assert_eq!(found.certainty, Some(DaiCertainty::Low));
        assert_eq!(found.explanation.unwrap().gap_causes, causes);
    }
}

#[test]
fn a_cut_slot_counts_at_the_sites_of_its_sensor_then() {
    let (f, default) = delivered();
    // From 12:05 on A has a channel in the second site and B is in the third.
    let dai = f.dai();
    let east = dai
        .create_site(CUSTOMER, "east", &[], &[channel(A)], &m(2))
        .unwrap();
    let west = dai
        .create_site(CUSTOMER, "west", &[B.to_string()], &[], &m(2))
        .unwrap();
    let of_b = (B, Kind::DhcpLease);
    for slot in [m(0), m(5)] {
        set_cut(&f, LEASES, slot, 1);
        set_cut(&f, of_b, slot, 2);
    }
    let whole = |site: &str| causes(&f, window(Some(site), "10.0.0.1", m(0), m(20)));
    assert_eq!(
        whole(&default),
        [cause(LEASES, m(0), m(10), 2), cause(of_b, m(0), m(5), 2)]
    );
    assert_eq!(whole(&east), [cause(LEASES, m(5), m(10), 1)]);
    assert_eq!(whole(&west), [cause(of_b, m(5), m(10), 2)]);
    for (site, time, kind) in [
        (&default, m(4), DaiSubjectKind::EvidenceGap),
        (&west, m(5) - 1, DaiSubjectKind::Ip),
        (&west, m(5), DaiSubjectKind::EvidenceGap),
        (&west, m(10), DaiSubjectKind::Ip),
    ] {
        let found = answer(&f, at(Some(site), "10.0.0.1", time));
        assert_eq!(found.kind, kind, "{time}");
    }
}

#[test]
fn the_customer_a_slot_was_stored_for_goes_on_reading_it() {
    let (f, default) = delivered();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    set_cut(&f, LEASES, m(10), 3);
    // One of a sensor that nothing names, which is in the default site.
    let unknown = ("piglet.gone.example", Kind::Kerberos);
    set_cut(&f, unknown, m(10), 5);
    let item = || at(Some(&default), "10.0.0.1", m(12));
    let expected = [
        cause(unknown, m(10), m(15), 5),
        cause(LEASES, m(10), m(15), 3),
    ];
    let mut found = causes(&f, item());
    found.sort_unstable_by_key(|cause| format!("{cause:?}").contains(A));
    assert_eq!(found, expected);
    let slots = f.store.dai_collection_status(CUSTOMER, NOW).unwrap();
    assert_eq!(slots.cut_slots.len(), 2);

    move_a_away(&f);
    let answered = answer(&f, item());
    let mut found = answered.explanation.unwrap().gap_causes;
    found.retain(|cause| matches!(cause, DaiGapCause::ObservationsLeftOut { .. }));
    found.sort_unstable_by_key(|cause| format!("{cause:?}").contains(A));
    assert_eq!(found, expected);
    let status = |customer| f.store.dai_collection_status(customer, NOW).unwrap();
    assert_eq!(status(CUSTOMER).cut_slots, slots.cut_slots);
    assert_eq!(status(OTHER).cut_slots, []);
}

#[test]
fn the_slots_of_a_storage_sensor_are_left_out() {
    let (f, _) = delivered();
    set_agents(&f, "a", &[INTEGRATED]);
    set_cut(&f, LEASES, m(10), 3);
    let read = || {
        let status = f.store.dai_collection_status(CUSTOMER, NOW).unwrap();
        let found = answer(&f, at(None, "10.0.0.1", m(12)));
        (found.kind, status.cut_slots.len())
    };
    let before = (DaiSubjectKind::EvidenceGap, 1);
    assert_eq!(read(), before);
    set_agents(&f, "a", &[STORAGE]);
    assert_eq!(read(), (DaiSubjectKind::Ip, 0));
    set_agents(&f, "a", &[INTEGRATED]);
    assert_eq!(read(), before);
}

#[test]
fn a_resolve_reads_as_many_rows_with_a_month_of_cut_slots_as_with_one() {
    let (f, _) = delivered();
    f.applied(A, &long_ack(m(0), "10.0.0.1", 1));
    set_cut(&f, LEASES, m(10), 1);
    let read = || {
        let items = [at(None, "10.0.0.1", m(12)), at(None, "10.0.0.50", m(12))];
        items.map(|item| snapshot_reads::iterated(|| causes(&f, item)))
    };
    let with_one = read();
    for (causes, rows) in &with_one {
        assert_eq!(causes, &[cause(LEASES, m(10), m(15), 1)]);
        assert!(*rows > 0);
    }
    for n in 0..30 * 288 {
        set_cut(&f, LEASES, m(10) + (n - 20 * 288) * SLOT, 1);
    }
    assert_eq!(read(), with_one);
}

// ---- The collection status ----

fn status(f: &Fixture) -> DaiCollectionStatus {
    f.store.dai_collection_status(CUSTOMER, NOW).unwrap()
}

fn entry(
    (sensor, kind): (&str, Kind),
    (start, end): (i64, i64),
    (left_out, left_out_one_device): (u64, u64),
) -> DaiCutSlots {
    DaiCutSlots {
        sensor: sensor.to_string(),
        kind,
        start,
        end,
        left_out,
        left_out_one_device,
    }
}

#[test]
fn the_collection_status_joins_and_orders_the_cut_slots() {
    let f = setup();
    let empty = status(&f);
    assert_eq!((empty.cut_slots, empty.has_more_cut_slots), (vec![], false));
    // Two runs with a break, and a change of the reason in the second.
    let names = (A, Kind::DnsName);
    for (slot, numbers) in [
        (m(0), (1, 1)),
        (m(5), (2, 0)),
        (m(15), (4, 0)),
        (m(20), (0, 3)),
        (m(25), (0, 5)),
        (m(30), (8, 2)),
    ] {
        put_cut(&f, CUSTOMER, names, slot, numbers);
    }
    // The same end: by sensor, then by kind number. A kind that is off is listed too.
    let same_end = [
        (A, Kind::DhcpLease),
        (A, Kind::SynFingerprint),
        (B, Kind::DhcpLease),
        ("piglet.gone.example", Kind::DhcpLease),
    ];
    for pair in same_end {
        put_cut(&f, CUSTOMER, pair, m(30), (1, 0));
    }
    put_cut(&f, OTHER, (D, Kind::DhcpLease), m(30), (1, 0));
    let last = (m(30), m(35));
    let status = status(&f);
    assert_eq!(
        status.cut_slots,
        [
            entry(same_end[0], last, (1, 0)),
            entry(same_end[1], last, (1, 0)),
            entry(names, last, (8, 2)),
            entry(same_end[2], last, (1, 0)),
            entry(same_end[3], last, (1, 0)),
            entry(names, (m(20), m(30)), (0, 8)),
            entry(names, (m(15), m(20)), (4, 0)),
            entry(names, (m(0), m(10)), (3, 1)),
        ]
    );
    assert!(!status.has_more_cut_slots);
}

#[test]
fn the_collection_status_has_the_cut_slots_of_30_days() {
    let f = setup();
    let oldest = NOW - 30 * DAY;
    for slot in [oldest - SLOT, oldest, NOW, NOW + SLOT] {
        set_cut(&f, LEASES, slot, 1);
    }
    let starts: Vec<i64> = status(&f).cut_slots.iter().map(|s| s.start).collect();
    assert_eq!(starts, [NOW, oldest]);
    let status = f.store.dai_collection_status(CUSTOMER, NOW + 1).unwrap();
    assert_eq!(status.cut_slots.len(), 1);
}

#[test]
fn the_collection_status_has_at_most_200_entries_of_cut_slots() {
    let f = setup();
    let max = i64::try_from(DAI_CUT_SLOTS_MAX_ENTRIES).unwrap();
    assert_eq!(max, 200);
    // None follows another.
    let slot = |n: i64| m(0) - 2 * n * SLOT;
    for n in 0..max {
        set_cut(&f, LEASES, slot(n), 1);
    }
    let full = status(&f);
    assert_eq!(
        (full.cut_slots.len(), full.has_more_cut_slots),
        (200, false)
    );
    // The oldest one is left out, whatever its sensor and kind.
    set_cut(&f, (A, Kind::Kerberos), slot(max), 1);
    let more = status(&f);
    assert_eq!(more.cut_slots, full.cut_slots);
    assert!(more.has_more_cut_slots);
}
