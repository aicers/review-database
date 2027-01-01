//! RADIUS session products, replay and lifecycle regressions.

use review_protocol::types::DaiAcctStatus;

use super::super::radius::{RadiusAccountRow, RadiusSession};
use super::*;

const Y: &str = "10.0.0.9";
const Z: &str = "10.0.0.10";
const SESSION_CF: &str = "dai radius sessions";
const ACCOUNT_CF: &str = "dai account bindings";
const DEVICE_CF: &str = "dai device accounts";

pub(super) fn radius(time: i64, status: DaiAcctStatus, addr: Option<&str>) -> DaiObservationBody {
    DaiObservationBody::RadiusSession {
        time,
        status,
        session_id: "session".into(),
        user: "alice@example.test".into(),
        calling_station_id: "00:00:00:00:00:09".into(),
        calling_mac: Some([0, 0, 0, 0, 0, 9]),
        called_station_id: String::new(),
        framed_ip: addr.map(ip),
        nas_ip: ip("10.0.0.240"),
        nas_id: String::new(),
        nas_port: 1,
        nas_port_id: "port".into(),
        nas_port_type: 15,
        server_ip: ip("10.0.0.241"),
    }
}

fn apply(f: &Fixture, time: i64, status: DaiAcctStatus, addr: Option<&str>) {
    f.observed(A, &radius(m(time), status, addr), m(time), m(time));
}

fn products(f: &Fixture, cf: &str) -> Vec<RadiusAccountRow> {
    f.rows(cf)
        .into_iter()
        .map(|(_, v)| super::super::super::deserialize(&v).unwrap())
        .collect()
}

fn replay(f: &Fixture, addr: &str) {
    replay_at(f, addr, NOON);
}

fn replay_at(f: &Fixture, addr: &str, now: i64) {
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let dai = f.dai();
    dai.write(|txn| {
        let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(addr))?;
        let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(addr))?;
        let mut current = super::super::binding::Bindings(stored.clone(), Vec::new());
        dai.replay_bindings(txn, CUSTOMER, (&site, ip(addr)), &mut current, m(-10), now)?;
        dai.write_bindings(txn, CUSTOMER, &site, ip(addr), &stored, &current.0)?;
        dai.write_ip_state(txn, &lock)
    })
    .unwrap();
}

#[test]
fn start_interim_ipless_stop_and_replay_share_one_interval() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 5, DaiAcctStatus::Interim, Some(Y));
    apply(&f, 10, DaiAcctStatus::Stop, None);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10)))]);
    for cf in [ACCOUNT_CF, DEVICE_CF] {
        let rows = products(&f, cf);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].end, rows[0].end_estimated), (Some(m(10)), false));
    }
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10)))]);
    assert!(f.evidence().iter().all(|(_, _, r)| r.is_binding_evidence()));
    assert_eq!(f.count("dai logons"), 0);
    assert_eq!(f.count("dai account evidence"), 0);
}

#[test]
fn stop_first_then_start_repartitions_without_losing_the_ipless_end() {
    let f = setup();
    apply(&f, 10, DaiAcctStatus::Stop, None);
    assert_eq!(f.count("dai accounts"), 1);
    assert_eq!(f.bindings(), []);
    assert_eq!(products(&f, DEVICE_CF).len(), 0);
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    assert_eq!(f.count(SESSION_CF), 1);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10)))]);
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10)))]);
}

#[test]
fn generations_and_a_late_earlier_interim_use_body_time() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 10, DaiAcctStatus::Stop, Some(Y));
    apply(&f, 20, DaiAcctStatus::Start, Some(Y));
    apply(&f, 5, DaiAcctStatus::Interim, Some(Y));
    assert_eq!(f.count(SESSION_CF), 2);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10))), (m(20), None)]);
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10))), (m(20), None)]);
}

#[test]
fn late_stop_splits_an_existing_generation_before_a_later_start() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 20, DaiAcctStatus::Start, Some(Y));
    apply(&f, 30, DaiAcctStatus::Stop, None);
    assert_eq!(f.count(SESSION_CF), 1);
    apply(&f, 10, DaiAcctStatus::Stop, None);
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
        }
        assert_eq!(f.count(SESSION_CF), 2);
        assert_eq!(f.spans(Y), [(m(0), Some(m(10))), (m(20), Some(m(30)))]);
        for cf in [ACCOUNT_CF, DEVICE_CF] {
            let rows = products(&f, cf);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].end, Some(m(10)));
            assert_eq!(rows[1].end, Some(m(30)));
            assert!(rows.iter().all(|row| !row.end_estimated));
        }
    }
}

#[test]
fn missed_start_keeps_the_first_interim_and_transitions_after_a_late_stop() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Interim, Some(Y));
    let mut body = radius(m(5), DaiAcctStatus::Interim, Some(Z));
    if let DaiObservationBody::RadiusSession {
        user, calling_mac, ..
    } = &mut body
    {
        *user = "bob@example.test".into();
        *calling_mac = Some([0, 0, 0, 0, 0, 10]);
    }
    f.observed(A, &body, m(5), m(5));
    if let DaiObservationBody::RadiusSession { time, .. } = &mut body {
        *time = m(20);
    }
    f.observed(A, &body, m(20), m(20));
    if let DaiObservationBody::RadiusSession {
        time,
        status,
        framed_ip,
        ..
    } = &mut body
    {
        *time = m(15);
        *status = DaiAcctStatus::Stop;
        *framed_ip = None;
    }
    f.observed(A, &body, m(15), m(15));
    let expected_accounts = f.rows(ACCOUNT_CF);
    let expected_devices = f.rows(DEVICE_CF);
    for addr in [Y, Z] {
        replay(&f, addr);
    }
    assert_eq!(f.spans(Y), [(m(0), Some(m(5)))]);
    assert_eq!(f.spans(Z), [(m(5), Some(m(15))), (m(20), None)]);
    assert_eq!(f.rows(ACCOUNT_CF), expected_accounts);
    assert_eq!(f.rows(DEVICE_CF), expected_devices);
    let alice = f.binding(Y, m(0)).device;
    let bob = f.binding(Z, m(5)).device;
    assert_ne!(alice, bob);
    let rows = products(&f, DEVICE_CF);
    assert!(
        rows.iter()
            .any(|row| row.device == Some(alice) && row.end == Some(m(5)))
    );
    assert!(
        rows.iter()
            .any(|row| row.device == Some(bob) && row.end == Some(m(15)))
    );
}

#[test]
fn mab_station_id_equality_ignores_separators_and_ascii_case() {
    let f = setup();
    let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession {
        user,
        calling_station_id,
        ..
    } = &mut body
    {
        *user = " Workstation-ID ".into();
        *calling_station_id = "workstation.id".into();
    }
    f.observed(A, &body, m(0), m(0));
    assert_eq!(f.spans(Y), [(m(0), None)]);
    assert_eq!(f.count("dai accounts"), 0);
    assert!(products(&f, ACCOUNT_CF).is_empty());
    assert!(products(&f, DEVICE_CF).is_empty());
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), None)]);
    assert!(products(&f, ACCOUNT_CF).is_empty());
    assert!(products(&f, DEVICE_CF).is_empty());
}

#[test]
fn ip_transition_releases_old_address_in_both_replays() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 10, DaiAcctStatus::Interim, Some(Z));
    apply(&f, 20, DaiAcctStatus::Stop, Some(Z));
    for addr in [Y, Z] {
        replay(&f, addr);
    }
    assert_eq!(f.spans(Y), [(m(0), Some(m(10)))]);
    assert_eq!(f.spans(Z), [(m(10), Some(m(20)))]);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 2);
    assert_eq!(products(&f, DEVICE_CF).len(), 1);
}

#[test]
fn inactivity_confirmations_are_preserved_for_rederivation() {
    for addr in [Some(Y), None] {
        for continuous in [false, true] {
            let f = setup();
            if addr.is_none() {
                f.applied(A, &Lease::ack(m(-1), Z, 9));
            }
            let mut start = radius(m(0), DaiAcctStatus::Start, addr);
            if addr.is_none()
                && let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut start
            {
                *calling_mac = Some([2, 0, 0, 0, 0, 9]);
            }
            f.observed(A, &start, m(0), m(0));
            for time in if continuous {
                vec![50, 100, 150]
            } else {
                vec![150]
            } {
                let mut body = start.clone();
                if let DaiObservationBody::RadiusSession {
                    time: t, status, ..
                } = &mut body
                {
                    *t = m(time);
                    *status = DaiAcctStatus::Interim;
                }
                f.observed(A, &body, m(time), m(time));
            }
            if addr.is_some() {
                replay(&f, Y);
            }
            for phase in 0..3 {
                let stopped = phase > 0;
                if phase == 1 {
                    let mut stop = start.clone();
                    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut stop {
                        *time = m(160);
                        *status = DaiAcctStatus::Stop;
                    }
                    f.observed(A, &stop, m(160), m(160));
                    // A late confirmation forces full re-derivation after the Stop.
                    let mut late = start.clone();
                    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut late {
                        *time = m(155);
                        *status = DaiAcctStatus::Interim;
                    }
                    f.observed(A, &late, m(155), m(155));
                }
                if phase == 2 {
                    let mut late_stop = start.clone();
                    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut late_stop {
                        *time = m(140);
                        *status = DaiAcctStatus::Stop;
                    }
                    f.observed(A, &late_stop, m(140), m(140));
                }
                let end = stopped.then_some(m(160));
                let expected = if addr.is_none() && phase == 2 {
                    vec![(
                        m(0),
                        Some(m(if continuous { 140 } else { 60 })),
                        !continuous,
                    )]
                } else if continuous && phase < 2 {
                    vec![(m(0), end, false)]
                } else {
                    vec![
                        (
                            m(0),
                            Some(m(if continuous { 140 } else { 60 })),
                            !continuous,
                        ),
                        (m(150), end, false),
                    ]
                };
                assert_eq!(product_spans(&f, DEVICE_CF), expected);
                if addr.is_some() {
                    replay(&f, Y);
                    assert_eq!(product_spans(&f, ACCOUNT_CF), expected);
                    assert_eq!(
                        f.spans(Y),
                        expected
                            .iter()
                            .map(|(s, e, _)| (*s, *e))
                            .collect::<Vec<_>>()
                    );
                    for (start, _, estimated) in &expected {
                        assert_eq!(f.binding(Y, *start).end_estimated, *estimated);
                    }
                }
            }
        }
    }
}

#[test]
fn vpn_local_mac_and_mab_classifications() {
    for variant in 0..5 {
        let f = setup();
        let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
        if let DaiObservationBody::RadiusSession {
            calling_mac,
            nas_port_type,
            user,
            ..
        } = &mut body
        {
            match variant {
                0 => *nas_port_type = 5,
                1 => *calling_mac = None,
                2 => *calling_mac = Some([2, 0, 0, 0, 0, 9]),
                3 => *user = "0011.2233.4455".into(),
                4 => *user = "000000000009".into(),
                _ => unreachable!(),
            }
        }
        f.observed(A, &body, m(0), m(0));
        assert_eq!(f.devices().len(), usize::from(variant >= 3));
        assert_eq!(products(&f, ACCOUNT_CF).len(), usize::from(variant < 3));
        assert_eq!(products(&f, DEVICE_CF).len(), 0);
        assert_eq!(f.count("dai accounts"), usize::from(variant < 3));
        assert_eq!(f.evidence()[0].2.is_binding_evidence(), variant >= 2);
    }
}

#[test]
fn sixty_fifth_transition_closes_generation_and_next_record_starts_another() {
    let f = setup();
    for time in 0..67 {
        apply(
            &f,
            time,
            if time == 0 {
                DaiAcctStatus::Start
            } else {
                DaiAcctStatus::Interim
            },
            Some(if time % 2 == 0 { Y } else { Z }),
        );
    }
    assert_eq!(f.count(SESSION_CF), 2);
    let sessions: Vec<RadiusSession> = f
        .rows(SESSION_CF)
        .into_iter()
        .map(|(_, v)| super::super::super::deserialize(&v).unwrap())
        .collect();
    assert!(sessions[0].capped);
    assert_eq!(sessions[0].records.len(), 65);
    assert!(sessions[0].closing.is_some());
    assert_eq!(sessions[1].records.len(), 1);
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
            replay(&f, Z);
        }
        let row = f.binding(Y, m(64));
        assert_eq!((row.end, row.end_estimated), (Some(m(65)), true));
        assert!(product_spans(&f, ACCOUNT_CF).contains(&(m(64), Some(m(65)), true)));
        assert_eq!(
            product_spans(&f, DEVICE_CF),
            vec![(m(0), Some(m(65)), true), (m(66), None, false)]
        );
    }
}

#[test]
fn later_ack_replaces_radius_and_stop_leaves_ack_open() {
    let f = setup();
    let mut start = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut start {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.applied(A, &Lease::ack(m(-1), Z, 9));
    f.observed(A, &start, m(0), m(0));
    f.applied(A, &Lease::ack(m(5), Y, 9));
    let mut stop = start;
    if let DaiObservationBody::RadiusSession {
        time,
        status,
        framed_ip,
        ..
    } = &mut stop
    {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
        *framed_ip = None;
    }
    f.observed(A, &stop, m(10), m(10));
    assert_eq!(f.spans(Y), [(m(0), Some(m(5))), (m(5), None)]);
    assert_eq!(
        f.binding(Y, m(5)).evidence_kind,
        kind_number(Kind::DhcpLease)
    );
    assert_eq!(products(&f, ACCOUNT_CF)[0].end, Some(m(10)));
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), Some(m(5))), (m(5), None)]);
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the cap, next-day creation and both replays in one timeline.
fn account_cap_is_shared_by_day_and_a_refused_record_stays_without_an_account() {
    let f = setup();
    let now = NOON + 8 * super::super::cursor::DAY;
    for n in 0..202 {
        let mut body = radius(m(n), DaiAcctStatus::Start, Some(Y));
        if let DaiObservationBody::RadiusSession {
            user,
            session_id,
            nas_port_type,
            ..
        } = &mut body
        {
            *user = format!("user{}", n.min(200));
            *session_id = format!("s{n}");
            *nas_port_type = 5;
        }
        f.enqueue(A, &body, m(n), m(n));
        f.store
            .apply_dai_slot(
                A,
                slot_floor(m(n)).unwrap(),
                DAI_APPLY_DEFAULT_MAX_COUNT,
                now,
            )
            .unwrap();
    }
    assert_eq!(f.count("dai accounts"), 200);
    let refused = f.store.dai_collection_status(CUSTOMER, now).unwrap();
    assert_eq!(
        refused
            .account_cap_exceeded
            .iter()
            .map(|row| row.count)
            .sum::<u64>(),
        2
    );
    let mut interim = radius(m(205), DaiAcctStatus::Interim, Some(Y));
    if let DaiObservationBody::RadiusSession {
        user,
        session_id,
        nas_port_type,
        ..
    } = &mut interim
    {
        *user = "user200".into();
        *session_id = "s200".into();
        *nas_port_type = 5;
    }
    f.enqueue(A, &interim, m(205), m(205));
    f.store
        .apply_dai_slot(
            A,
            slot_floor(m(205)).unwrap(),
            DAI_APPLY_DEFAULT_MAX_COUNT,
            now + super::super::cursor::DAY,
        )
        .unwrap();
    assert_eq!(f.count("dai accounts"), 201);
    replay(&f, Y);
    let sessions: Vec<RadiusSession> = f
        .rows(SESSION_CF)
        .into_iter()
        .map(|(_, v)| super::super::super::deserialize(&v).unwrap())
        .collect();
    let still_refused = sessions
        .iter()
        .filter(|s| s.records.iter().all(|r| r.account.is_none()))
        .count();
    assert_eq!(still_refused, 1);
    let created_later = sessions.iter().find(|s| s.records.len() == 2).unwrap();
    assert_eq!(created_later.records[0].account, None);
    assert!(created_later.records[1].account.is_some());
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let key = binding_key(CUSTOMER, &site, ip(Y), m(205));
    assert!(f.rows(ACCOUNT_CF).iter().any(|(k, _)| k.as_ref() == key));
    let before = f.rows(ACCOUNT_CF);
    // A late confirming record forces session derivation after address replay.
    if let DaiObservationBody::RadiusSession { time, .. } = &mut interim {
        *time = m(207);
    }
    f.enqueue(A, &interim, m(210), m(210));
    f.store
        .apply_dai_slot(
            A,
            slot_floor(m(210)).unwrap(),
            DAI_APPLY_DEFAULT_MAX_COUNT,
            now + super::super::cursor::DAY,
        )
        .unwrap();
    assert_eq!(f.count("dai accounts"), 201);
    let session: RadiusSession = f
        .rows(SESSION_CF)
        .iter()
        .find_map(|(_, v)| {
            let row: RadiusSession = super::super::super::deserialize(v).unwrap();
            (row.records.len() == 3).then_some(row)
        })
        .unwrap();
    assert_eq!(session.records[0].account, None);
    assert_eq!(session.records[1].account, session.records[2].account);
    assert!(session.records[1].account.is_some());
    assert_eq!(
        f.rows(ACCOUNT_CF)
            .iter()
            .map(|(k, _)| k)
            .collect::<Vec<_>>(),
        before.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );
    let rows = f.rows(ACCOUNT_CF);
    let (_, value) = rows.iter().find(|(k, _)| k.as_ref() == key).unwrap();
    let row: RadiusAccountRow = super::super::super::deserialize(value).unwrap();
    assert_eq!(row.account, session.records[1].account.unwrap());
    assert_eq!(row.end, None);
    assert!(!row.end_estimated);
    assert_eq!(row.last, m(207));
    assert_eq!(f.count("dai devices"), 0);
    assert_eq!(
        f.store
            .dai_collection_status(CUSTOMER, now + super::super::cursor::DAY)
            .unwrap()
            .account_cap_exceeded
            .iter()
            .map(|row| row.count)
            .sum::<u64>(),
        2
    );
}

#[test]
fn a_local_mac_replayed_after_dhcp_uses_the_newly_available_owner() {
    let f = setup();
    let mut body = radius(m(10), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &body, m(10), m(10));
    assert_eq!(f.devices().len(), 0);
    f.applied(A, &Lease::ack(m(5), Y, 9));
    assert_eq!(f.spans(Y), [(m(5), None)]);
    let binding = f.binding(Y, m(5));
    assert_eq!(binding.evidence_kind, kind_number(Kind::DhcpLease));
    assert_eq!(binding.last_strong, m(5));
    assert_eq!(products(&f, DEVICE_CF).len(), 1);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(5), None)]);
}

#[test]
fn a_different_devices_late_ack_precedes_the_radius_binding() {
    let f = setup();
    apply(&f, 10, DaiAcctStatus::Start, Some(Y));
    f.applied(A, &Lease::ack(m(5), Y, 1));
    assert_eq!(f.spans(Y), [(m(5), Some(m(10))), (m(10), None)]);
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(5), Some(m(10))), (m(10), None)]);
}

#[test]
fn retention_and_customer_erasure_include_all_radius_families() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 10, DaiAcctStatus::Stop, None);
    f.store
        .dai()
        .apply_whole_retention(m(10) + 180 * super::super::cursor::DAY)
        .unwrap();
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
    f.store
        .dai()
        .apply_whole_retention(m(11) + 180 * super::super::cursor::DAY)
        .unwrap();
    for cf in [SESSION_CF, ACCOUNT_CF, DEVICE_CF] {
        assert_eq!(f.count(cf), 0);
    }
    apply(&f, 200, DaiAcctStatus::Start, Some(Y));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    for cf in [SESSION_CF, ACCOUNT_CF, DEVICE_CF] {
        assert_eq!(f.count(cf), 0);
    }
}

#[test]
fn identical_nas_and_session_at_two_sites_are_independent() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let remote = f
        .dai()
        .create_site(CUSTOMER, "remote", &[B.into()], &[], &m(-10))
        .unwrap();
    let start = radius(m(0), DaiAcctStatus::Start, Some(Y));
    for sensor in [A, B] {
        f.observed(sensor, &start, m(0), m(0));
    }
    assert_eq!(f.count(SESSION_CF), 2);
    apply(&f, 10, DaiAcctStatus::Stop, None);
    replay(&f, Y);
    let bindings = f.binding_rows(CUSTOMER);
    assert_eq!(bindings.len(), 2);
    assert_eq!(
        bindings
            .iter()
            .find(|(site, ..)| *site == remote)
            .unwrap()
            .3
            .end,
        None
    );
    assert_eq!(
        bindings
            .iter()
            .find(|(site, ..)| *site != remote)
            .unwrap()
            .3
            .end,
        Some(m(10))
    );
}

#[test]
fn account_merge_rewrites_session_decisions_and_both_products() {
    let f = setup();
    for (time, user, session, addr) in [
        (0, "CORP\\alice", "domain", Y),
        (1, "alice@example.test", "realm", Z),
    ] {
        let mut body = radius(m(time), DaiAcctStatus::Start, Some(addr));
        if let DaiObservationBody::RadiusSession {
            user: u,
            session_id,
            ..
        } = &mut body
        {
            *u = user.into();
            *session_id = session.into();
        }
        f.observed(A, &body, m(time), m(time));
    }
    assert_eq!(f.count("dai accounts"), 2);
    f.store
        .replace_dai_netbios_realms(
            CUSTOMER,
            0,
            &[crate::DaiNetbiosRealm {
                domain: "CORP".into(),
                realm: "example.test".into(),
            }],
            NOON,
        )
        .unwrap();
    assert_eq!(f.count("dai accounts"), 1);
    let accounts: BTreeSet<_> = products(&f, ACCOUNT_CF).iter().map(|r| r.account).collect();
    assert_eq!(accounts.len(), 1);
    for row in products(&f, DEVICE_CF) {
        assert!(accounts.contains(&row.account));
    }
    for (_, value) in f.rows(SESSION_CF) {
        let row: RadiusSession = super::super::super::deserialize(&value).unwrap();
        for record in row.records {
            assert!(accounts.contains(&record.account.unwrap()));
        }
    }
    replay(&f, Y);
    assert_eq!(
        products(&f, ACCOUNT_CF)
            .iter()
            .map(|r| r.account)
            .collect::<BTreeSet<_>>(),
        accounts
    );
}

#[test]
fn device_merge_and_split_move_device_accounts_by_calling_mac() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let radius_device = f.binding(Y, m(0)).device;
    f.applied(A, &Lease::ack(m(1), Z, 1));
    let survivor = f.owner(1);
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[radius_device],
            &crate::DaiDeviceContextEdit::default(),
            &NOON,
        )
        .unwrap();
    assert_eq!(products(&f, DEVICE_CF)[0].device, Some(survivor));
    let id: crate::DaiIdentifier = (&Identifier::mac("00:00:00:00:00:09")).into();
    let new = f
        .dai()
        .split_device(CUSTOMER, survivor, &[id], &NOON)
        .unwrap();
    assert_eq!(products(&f, DEVICE_CF)[0].device, Some(new));
    replay(&f, Y);
    assert_eq!(products(&f, DEVICE_CF)[0].device, Some(new));
}

#[test]
fn online_backup_restore_preserves_radius_rows() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 10, DaiAcctStatus::Stop, None);
    let before: Vec<_> = [SESSION_CF, ACCOUNT_CF, DEVICE_CF]
        .into_iter()
        .map(|cf| f.rows(cf))
        .collect();
    let Fixture {
        store,
        _permit,
        dirs: _dirs,
    } = f;
    let store = std::sync::Arc::new(std::sync::RwLock::new(Rc::try_unwrap(store).ok().unwrap()));
    crate::backup::create(&store, true, 2).unwrap();
    store
        .read()
        .unwrap()
        .delete_dai_customer(CUSTOMER, &[])
        .unwrap();
    store.write().unwrap().restore_from_backup(1).unwrap();
    let restored = store.read().unwrap();
    for (family, expected) in [SESSION_CF, ACCOUNT_CF, DEVICE_CF].into_iter().zip(before) {
        let db = restored.states.db();
        let cf = db.cf_handle(family).unwrap();
        let rows: Vec<_> = db
            .iterator_cf(cf, rocksdb::IteratorMode::Start)
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows, expected);
    }
}

#[test]
fn verified_machine_account_attaches_to_a_real_radius_binding() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let device = f.binding(Y, m(0)).device;
    f.observed(A, &verified(Y, "station$"), m(1), m(1));
    assert_eq!(f.binding(Y, m(0)).last_strong, m(1));
    assert!(f.device(device).identifiers.contains(&Identifier {
        kind: IdentifierKind::MachineAccount,
        value: format!("STATION$@{REALM}")
    }));
}

#[test]
fn ipless_stop_can_discover_the_device_and_close_from_session_start() {
    let f = setup();
    let mut start = radius(m(0), DaiAcctStatus::Start, None);
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut start {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &start, m(0), m(0));
    assert_eq!(products(&f, DEVICE_CF).len(), 0);
    f.applied(A, &Lease::ack(m(5), Z, 9));
    let mut stop = start;
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut stop {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
    }
    f.observed(A, &stop, m(10), m(10));
    let rows = products(&f, DEVICE_CF);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].end, Some(m(10)));
    let (key, _) = f.rows(DEVICE_CF).remove(0);
    let mut reader = KeyReader::new(&key);
    reader.u32().unwrap();
    reader.uuid().unwrap();
    assert_eq!(reader.i64().unwrap(), m(0));
    assert_eq!(f.device(f.owner(9)).first_seen, Some(m(0)));
}

#[test]
fn same_slot_records_apply_by_body_time_instead_of_first_seen() {
    let f = setup();
    let first = radius(m(1), DaiAcctStatus::Start, Some(Y));
    let last = radius(m(2), DaiAcctStatus::Stop, None);
    f.enqueue(A, &first, m(3), m(3));
    f.enqueue(A, &last, m(0), m(0));
    f.apply_all();
    assert_eq!(f.spans(Y), [(m(1), Some(m(2)))]);
    let session: RadiusSession =
        super::super::super::deserialize(&f.rows(SESSION_CF)[0].1).unwrap();
    assert!(session.records[0].evidence.first_seen > session.records[1].evidence.first_seen);
}

#[test]
fn crossed_strong_evidence_reopens_both_radius_products_at_the_next_interim() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    f.applied(A, &Lease::ack(m(10), Y, 1));
    apply(&f, 15, DaiAcctStatus::Interim, Some(Y));
    apply(&f, 20, DaiAcctStatus::Interim, Some(Y));
    apply(&f, 18, DaiAcctStatus::Stop, None);
    replay(&f, Y);
    assert_eq!(
        f.spans(Y),
        [
            (m(0), Some(m(10))),
            (m(10), Some(m(15))),
            (m(15), Some(m(18))),
            (m(20), None)
        ]
    );
    let rows = products(&f, ACCOUNT_CF);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].end, Some(m(10)));
    assert_eq!(rows[1].end, Some(m(18)));
}

#[test]
fn replay_uses_the_owner_at_record_time_after_evidence_aging() {
    let f = setup();
    f.update_settings(|s| s.evidence_aging_secs = 60);
    f.applied(A, &Lease::ack(m(0), Z, 9));
    let earlier = f.owner(9);
    let mut body = radius(m(1), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &body, m(1), m(1));
    f.applied(A, &Lease::ack(m(20), Z, 9));
    assert_ne!(earlier, f.owner(9));
    replay(&f, Y);
    assert_eq!(f.binding(Y, m(1)).device, earlier);
    assert_eq!(products(&f, DEVICE_CF)[0].device, Some(earlier));
}

#[test]
fn radius_replaces_arp_but_preserves_the_same_devices_dhcpv6_binding() {
    for kind in [Kind::ArpPair, Kind::Dhcpv6Lease] {
        for same in [false, true] {
            let f = setup();
            let addr = if kind == Kind::Dhcpv6Lease {
                "fd00::9"
            } else {
                Y
            };
            f.applied(A, &Lease::ack(m(-1), Z, 9));
            let before = if kind == Kind::ArpPair {
                DaiObservationBody::ArpPair {
                    mac: [2, 0, 0, 0, 0, 9],
                    ip: ip(addr),
                    vlan: None,
                    gratuitous: false,
                }
            } else {
                super::kind_tests::dhcpv6(m(0), addr, None)
            };
            f.observed(A, &before, m(0), m(0));
            let mut body = radius(m(1), DaiAcctStatus::Start, Some(addr));
            if same && let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
                *calling_mac = Some([2, 0, 0, 0, 0, 9]);
            }
            f.observed(A, &body, m(1), m(1));
            replay(&f, addr);
            if same && kind == Kind::Dhcpv6Lease {
                assert_eq!(f.spans(addr), [(m(0), None)]);
                assert_eq!(f.binding(addr, m(0)).last_strong, m(0));
            } else {
                assert_eq!(f.spans(addr), [(m(0), Some(m(1))), (m(1), None)]);
                assert_eq!(
                    f.binding(addr, m(1)).evidence_kind,
                    kind_number(Kind::RadiusSession)
                );
            }
        }
    }
}

#[test]
fn account_binding_does_not_transition_when_only_the_device_changes() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let mut body = radius(m(10), DaiAcctStatus::Interim, Some(Y));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some([0, 0, 0, 0, 0, 10]);
    }
    f.observed(A, &body, m(10), m(10));
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
    assert_eq!(products(&f, DEVICE_CF).len(), 2);
    assert_eq!(f.spans(Y), [(m(0), Some(m(10))), (m(10), None)]);
    replay(&f, Y);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
}

#[test]
fn an_estimated_product_keeps_its_account_after_the_session_row_expires() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let now = m(30) + 180 * super::super::cursor::DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    assert_eq!(f.count(SESSION_CF), 0);
    assert_eq!(f.count("dai accounts"), 1);
    let before = f.bindings();
    replay(&f, Y);
    assert_eq!(f.bindings(), before);
    for cf in [ACCOUNT_CF, DEVICE_CF] {
        let rows = products(&f, cf);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].end, rows[0].end_estimated), (Some(m(60)), true));
    }
}

#[test]
fn expired_session_bindings_are_preserved_between_replayed_dhcp_records() {
    for later_ack in [false, true] {
        let f = setup();
        apply(&f, 0, DaiAcctStatus::Start, Some(Y));
        let device = f.binding(Y, m(0)).device;
        f.store
            .dai()
            .apply_whole_retention(m(30) + 180 * super::super::cursor::DAY)
            .unwrap();
        assert_eq!(f.count(SESSION_CF), 0);

        // The session and its evidence expired, but its estimated binding
        // survives. New evidence on either side must preserve that interval.
        let mut earlier = Lease::ack(m(-5), Y, 1);
        earlier.secs = None;
        f.applied(A, &earlier);
        if later_ack {
            f.applied(A, &Lease::ack(m(5), Y, 2));
        }
        replay(&f, Y);
        let mut expected = vec![(m(-5), Some(m(0))), (m(0), Some(m(60)))];
        if later_ack {
            expected[1].1 = Some(m(5));
            expected.push((m(5), None));
        }
        assert_eq!(f.spans(Y), expected);
        let archived = f.binding(Y, m(0));
        assert_eq!(archived.device, device);
        assert_eq!(archived.evidence_kind, kind_number(Kind::RadiusSession));
        assert_eq!(f.count(SESSION_CF), 0);
        assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
        assert_eq!(products(&f, DEVICE_CF).len(), 1);
    }
}

#[test]
fn empty_radius_user_binds_the_device_without_account_products() {
    let f = setup();
    let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { user, .. } = &mut body {
        user.clear();
    }
    f.observed(A, &body, m(0), m(0));
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(0), None)]);
    assert_eq!(f.count("dai accounts"), 0);
    assert!(products(&f, ACCOUNT_CF).is_empty());
    assert!(products(&f, DEVICE_CF).is_empty());
}

#[test]
fn splitting_an_unrelated_device_preserves_radius_device_accounts() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let before = f.rows(DEVICE_CF);
    f.applied(A, &Lease::ack(m(1), Z, 1));
    let original = f.owner(1);
    f.applied(A, &Lease::ack(m(2), "10.0.0.11", 2));
    f.dai()
        .merge_devices(
            CUSTOMER,
            original,
            &[f.owner(2)],
            &crate::DaiDeviceContextEdit::default(),
            &NOON,
        )
        .unwrap();
    let id: crate::DaiIdentifier = (&mac_id(1)).into();
    let new = f
        .dai()
        .split_device(CUSTOMER, original, &[id], &NOON)
        .unwrap();
    assert_ne!(original, new);
    assert_eq!(f.rows(DEVICE_CF), before);
    replay(&f, Y);
    assert_eq!(f.rows(DEVICE_CF), before);
}

#[test]
fn ipless_stop_with_a_new_calling_mac_discovers_the_device() {
    let f = setup();
    f.applied(A, &Lease::ack(m(-5), Z, 9));
    let mut body = radius(m(0), DaiAcctStatus::Start, None);
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = None;
    }
    f.observed(A, &body, m(0), m(0));
    assert!(products(&f, DEVICE_CF).is_empty());
    if let DaiObservationBody::RadiusSession {
        time,
        status,
        calling_mac,
        ..
    } = &mut body
    {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &body, m(10), m(10));
    let rows = products(&f, DEVICE_CF);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].device, Some(f.owner(9)));
    assert_eq!(rows[0].end, Some(m(10)));
    assert!(!rows[0].end_estimated);
    let (key, _) = f.rows(DEVICE_CF).remove(0);
    let mut reader = KeyReader::new(&key);
    reader.u32().unwrap();
    reader.uuid().unwrap();
    assert_eq!(reader.i64().unwrap(), m(0));
    assert!(products(&f, ACCOUNT_CF).is_empty());
}

#[test]
fn interim_at_exact_inactivity_boundary_extends_all_products() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    apply(&f, 60, DaiAcctStatus::Interim, Some(Y));
    apply(&f, 70, DaiAcctStatus::Stop, None);
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
        }
        assert_eq!(f.spans(Y), [(m(0), Some(m(70)))]);
        for cf in [ACCOUNT_CF, DEVICE_CF] {
            let rows = products(&f, cf);
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].end, rows[0].end_estimated), (Some(m(70)), false));
        }
    }
}

#[test]
fn address_replay_does_not_conflict_with_an_unrelated_radius_session() {
    for addr in [Y, "10.0.0.11"] {
        let f = setup();
        apply(&f, 0, DaiAcctStatus::Start, Some(Y));
        let mut other = radius(m(1), DaiAcctStatus::Start, Some(Z));
        if let DaiObservationBody::RadiusSession {
            session_id,
            user,
            calling_mac,
            ..
        } = &mut other
        {
            *session_id = "unrelated".into();
            *user = "bob@example.test".into();
            *calling_mac = Some([0, 0, 0, 0, 0, 10]);
        }
        f.observed(A, &other, m(1), m(1));
        f.applied(A, &Lease::ack(m(2), "10.0.0.11", 1));
        let (other_key, other_value) = f
            .rows(SESSION_CF)
            .into_iter()
            .find(|(_, value)| {
                let row: RadiusSession = super::super::super::deserialize(value).unwrap();
                row.ips == [ip(Z)]
            })
            .unwrap();
        let other_session: RadiusSession = super::super::super::deserialize(&other_value).unwrap();
        let product_key = other_session.device_accounts.first().unwrap();
        let product_value = f
            .rows(DEVICE_CF)
            .into_iter()
            .find(|(key, _)| key.as_ref() == product_key)
            .unwrap()
            .1;
        let attempts = std::cell::Cell::new(0);
        let site = f.store.ensure_default_site(CUSTOMER).unwrap();
        let dai = f.dai();
        dai.write(|txn| {
            attempts.set(attempts.get() + 1);
            let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(addr))?;
            let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(addr))?;
            let mut current = super::super::binding::Bindings(stored.clone(), Vec::new());
            dai.replay_bindings(txn, CUSTOMER, (&site, ip(addr)), &mut current, m(-10), NOON)?;
            dai.write_bindings(txn, CUSTOMER, &site, ip(addr), &stored, &current.0)?;
            dai.write_ip_state(txn, &lock)?;
            if attempts.get() == 1 {
                // A separate transaction updates the unrelated rows before this one commits.
                dai.db
                    .put_cf(dai.radius_sessions.cf, &other_key, &other_value)?;
                dai.db
                    .put_cf(dai.device_accounts.cf, product_key, &product_value)?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(attempts.get(), 1);
        assert_eq!(f.spans(Y), [(m(0), None)]);
        assert_eq!(f.spans(Z), [(m(1), None)]);
    }
}

#[test]
fn closing_one_session_preserves_a_colliding_open_device_account() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let mut other = radius(m(0), DaiAcctStatus::Start, Some(Z));
    if let DaiObservationBody::RadiusSession { session_id, .. } = &mut other {
        *session_id = "other".into();
    }
    f.observed(A, &other, m(0), m(0));
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut other {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
    }
    f.observed(A, &other, m(10), m(10));
    let rows = products(&f, DEVICE_CF);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].end, None, "the first session is still open");
    replay(&f, Z);
    assert_eq!(products(&f, DEVICE_CF)[0].end, None);
}

#[test]
fn touching_a_missing_account_fails_without_recreating_it() {
    let f = setup();
    let dai = f.dai();
    let account = uuid::Uuid::nil();
    dai.write(|txn| {
        assert!(!dai.touch_existing_account(txn, CUSTOMER, account)?);
        assert!(dai.touch_account(txn, CUSTOMER, account).is_err());
        Ok(())
    })
    .unwrap();
    assert_eq!(f.count("dai accounts"), 0);
}

#[test]
fn radius_replay_retries_when_its_account_is_concurrently_rewritten() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let accounts = f.rows("dai accounts");
    let (account_key, account_value) = accounts.first().unwrap();
    let decisions = f.rows(SESSION_CF);
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let dai = f.dai();
    let attempts = std::cell::Cell::new(0);
    dai.write(|txn| {
        attempts.set(attempts.get() + 1);
        let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(Y))?;
        let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(Y))?;
        let mut current = super::super::binding::Bindings(stored.clone(), Vec::new());
        dai.replay_bindings(txn, CUSTOMER, (&site, ip(Y)), &mut current, m(-10), NOON)?;
        dai.write_bindings(txn, CUSTOMER, &site, ip(Y), &stored, &current.0)?;
        dai.write_ip_state(txn, &lock)?;
        if attempts.get() == 1 {
            // Retention and account merges write this same account key.
            dai.db.put_cf(dai.accounts.cf, account_key, account_value)?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts.get(), 2);
    assert_eq!(f.rows("dai accounts"), accounts);
    assert_eq!(f.rows(SESSION_CF), decisions);
    for cf in [ACCOUNT_CF, DEVICE_CF] {
        assert_eq!(product_spans(&f, cf), [(m(0), None, false)]);
    }
}

#[test]
fn replay_after_account_merge_keeps_the_later_colliding_end() {
    let f = setup();
    let mut domain = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { user, .. } = &mut domain {
        *user = "CORP\\alice".into();
    }
    f.observed(A, &domain, m(0), m(0));
    let mut realm = radius(m(0), DaiAcctStatus::Start, Some(Z));
    if let DaiObservationBody::RadiusSession { session_id, .. } = &mut realm {
        *session_id = "realm".into();
    }
    f.observed(A, &realm, m(0), m(0));
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut realm {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
    }
    f.observed(A, &realm, m(10), m(10));
    f.store
        .replace_dai_netbios_realms(
            CUSTOMER,
            0,
            &[crate::DaiNetbiosRealm {
                domain: "CORP".into(),
                realm: "example.test".into(),
            }],
            NOON,
        )
        .unwrap();
    assert_eq!(products(&f, DEVICE_CF).len(), 1);
    assert_eq!(products(&f, DEVICE_CF)[0].end, None);
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut domain {
        *time = m(5);
        *status = DaiAcctStatus::Stop;
    }
    f.observed(A, &domain, m(5), m(5));
    assert_eq!(products(&f, DEVICE_CF)[0].end, Some(m(10)));
    replay(&f, Y);
    assert_eq!(products(&f, DEVICE_CF)[0].end, Some(m(10)));
}

#[test]
fn vpn_replay_keeps_unexpired_products_after_old_evidence_expires() {
    let f = setup();
    let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { nas_port_type, .. } = &mut body {
        *nas_port_type = 5;
    }
    f.observed(A, &body, m(0), m(0));
    let later = m(10) + 180 * super::super::cursor::DAY;
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut body {
        *time = later;
        *status = DaiAcctStatus::Interim;
    }
    f.enqueue(A, &body, later, later);
    f.store
        .apply_dai_slot(
            A,
            slot_floor(later).unwrap(),
            DAI_APPLY_DEFAULT_MAX_COUNT,
            later,
        )
        .unwrap();
    assert_eq!(products(&f, ACCOUNT_CF).len(), 2);
    f.store
        .dai()
        .apply_whole_retention(m(11) + 180 * super::super::cursor::DAY)
        .unwrap();
    assert_eq!(products(&f, ACCOUNT_CF).len(), 2);
    replay(&f, Y);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 2);
}

#[test]
fn simultaneous_vpn_sessions_cannot_close_each_others_account_binding() {
    let f = setup();
    for id in ["a", "b"] {
        let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
        if let DaiObservationBody::RadiusSession {
            session_id,
            user,
            nas_port_type,
            ..
        } = &mut body
        {
            *session_id = id.into();
            *user = format!("{id}@example.test");
            *nas_port_type = 5;
        }
        f.observed(A, &body, m(0), m(0));
    }
    let rows = products(&f, ACCOUNT_CF);
    assert_eq!(rows.len(), 1);
    let winner = rows[0].session.clone();
    let (_, value) = f
        .rows(SESSION_CF)
        .into_iter()
        .find(|(key, _)| key.as_ref() == winner)
        .unwrap();
    let session: RadiusSession = super::super::super::deserialize(&value).unwrap();
    let DaiObservationBody::RadiusSession {
        session_id: winner_id,
        ..
    } = &session.records[0].evidence.body
    else {
        unreachable!();
    };
    let loser_id = if winner_id == "a" { "b" } else { "a" };
    for (minute, id, status) in [
        (5, loser_id, DaiAcctStatus::Stop),
        (7, loser_id, DaiAcctStatus::Interim),
        (8, loser_id, DaiAcctStatus::Stop),
        (10, winner_id.as_str(), DaiAcctStatus::Interim),
        (15, winner_id.as_str(), DaiAcctStatus::Stop),
        (20, loser_id, DaiAcctStatus::Interim),
    ] {
        let mut body = radius(m(minute), status, Some(Y));
        if let DaiObservationBody::RadiusSession {
            session_id,
            user,
            nas_port_type,
            ..
        } = &mut body
        {
            *session_id = id.into();
            *user = format!("{id}@example.test");
            *nas_port_type = 5;
        }
        f.observed(A, &body, m(minute), m(minute));
        for recompute in [false, true] {
            if recompute {
                replay(&f, Y);
            }
            let rows = products(&f, ACCOUNT_CF);
            let row = rows.iter().find(|row| row.session == winner).unwrap();
            assert_eq!(row.end, (minute >= 15).then_some(m(15)));
            assert_eq!(row.last, if minute >= 10 { m(10) } else { m(0) });
        }
    }
}

#[test]
fn retained_sessions_do_not_restore_expired_account_products() {
    use super::super::cursor::DAY;

    for (addr, virtual_port) in [(Some(Y), false), (Some(Y), true), (None, false)] {
        let f = setup();
        if addr.is_none() {
            apply(&f, -1, DaiAcctStatus::Start, Some(Z));
        }
        let mut body = radius(m(0), DaiAcctStatus::Start, addr);
        if let DaiObservationBody::RadiusSession {
            nas_port_type,
            session_id,
            ..
        } = &mut body
        {
            *nas_port_type = if virtual_port { 5 } else { 15 };
            *session_id = "retained".into();
        }
        f.observed(A, &body, m(0), m(0));
        let expired_account = products(
            &f,
            if addr.is_some() {
                ACCOUNT_CF
            } else {
                DEVICE_CF
            },
        )[0]
        .account;
        for day in [1, 181] {
            let at = m(0) + day * DAY;
            if let DaiObservationBody::RadiusSession {
                time, status, user, ..
            } = &mut body
            {
                *time = at;
                *status = DaiAcctStatus::Interim;
                *user = "bob@example.test".into();
            }
            f.enqueue(A, &body, at, at);
            f.store
                .apply_dai_slot(A, slot_floor(at).unwrap(), DAI_APPLY_DEFAULT_MAX_COUNT, at)
                .unwrap();
        }
        let now = m(0) + 182 * DAY;
        f.store.dai().apply_whole_retention(now).unwrap();
        let assert_expired = || {
            assert!(!f.rows("dai accounts").iter().any(|(key, _)| {
                key.as_ref() == super::super::account::account_key(CUSTOMER, expired_account)
            }));
            for cf in [ACCOUNT_CF, DEVICE_CF] {
                let rows = products(&f, cf);
                assert!(rows.iter().all(|row| row.account != expired_account));
                if (cf == ACCOUNT_CF && addr.is_some()) || (cf == DEVICE_CF && !virtual_port) {
                    assert!(!rows.is_empty());
                }
            }
        };
        assert_expired();
        if addr.is_some() {
            replay_at(&f, Y, now);
            assert_expired();
        }
        if let DaiObservationBody::RadiusSession { time, .. } = &mut body {
            *time = now;
        }
        f.enqueue(A, &body, now, now);
        f.store
            .apply_dai_slot(
                A,
                slot_floor(now).unwrap(),
                DAI_APPLY_DEFAULT_MAX_COUNT,
                now,
            )
            .unwrap();
        assert_expired();
        assert_eq!(f.count(SESSION_CF), 1);
    }
}

#[test]
fn simultaneous_device_sessions_cannot_close_each_others_binding() {
    let f = setup();
    let record = |minute, status, n| {
        let mut body = radius(m(minute), status, Some(Y));
        if let DaiObservationBody::RadiusSession {
            session_id,
            calling_mac,
            calling_station_id,
            ..
        } = &mut body
        {
            *session_id = format!("session-{n}");
            *calling_mac = Some([0, 0, 0, 0, 0, n]);
            *calling_station_id = format!("00:00:00:00:00:{n:02x}");
        }
        body
    };
    for n in [9, 10] {
        f.observed(A, &record(0, DaiAcctStatus::Start, n), m(0), m(0));
    }
    let winner = f.binding(Y, m(0)).device;
    let loser = if f.binding(Y, m(0)).evidence_identifier == Identifier::mac("00:00:00:00:00:09") {
        10
    } else {
        9
    };
    f.observed(A, &record(5, DaiAcctStatus::Stop, loser), m(5), m(5));
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
        }
        assert_eq!(f.spans(Y), [(m(0), None)]);
        let row = f.binding(Y, m(0));
        assert_eq!(row.device, winner);
        assert_eq!(row.last_strong, m(0));
    }
}

#[test]
fn ipless_records_after_stop_preserve_the_completed_device_interval() {
    for status in [DaiAcctStatus::Stop, DaiAcctStatus::Interim] {
        let f = setup();
        apply(&f, 0, DaiAcctStatus::Start, Some(Y));
        apply(&f, 10, DaiAcctStatus::Stop, None);
        apply(&f, 20, status, None);
        for recompute in [false, true] {
            if recompute {
                replay(&f, Y);
            }
            assert_eq!(product_spans(&f, DEVICE_CF), [(m(0), Some(m(10)), false)]);
        }
    }
}

#[test]
fn reused_session_key_preserves_archived_products_until_their_own_expiry() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    let now = m(30) + 180 * super::super::cursor::DAY;
    f.store.dai().apply_whole_retention(now).unwrap();
    assert_eq!(f.count(SESSION_CF), 0);
    let old_account = f.rows(ACCOUNT_CF)[0].clone();
    let old_device = f.rows(DEVICE_CF)[0].clone();
    let body = radius(now, DaiAcctStatus::Start, Some(Y));
    f.enqueue(A, &body, now, now);
    f.store
        .apply_dai_slot(
            A,
            slot_floor(now).unwrap(),
            DAI_APPLY_DEFAULT_MAX_COUNT,
            now,
        )
        .unwrap();
    replay_at(&f, Y, now);
    for (cf, old) in [(ACCOUNT_CF, old_account), (DEVICE_CF, old_device)] {
        assert!(f.rows(cf).contains(&old));
        assert_eq!(f.count(cf), 2);
    }
    f.store
        .dai()
        .apply_whole_retention(m(60) + 180 * super::super::cursor::DAY)
        .unwrap();
    assert_eq!(f.count(ACCOUNT_CF), 2);
    f.store
        .dai()
        .apply_whole_retention(m(60) + 180 * super::super::cursor::DAY + 1)
        .unwrap();
    assert_eq!(f.count(ACCOUNT_CF), 1);
    assert_eq!(f.count(DEVICE_CF), 1);
}

#[test]
fn duplicate_radius_merges_seen_bounds_at_every_indexed_address() {
    let f = setup();
    let body = radius(m(0), DaiAcctStatus::Start, Some(Y));
    f.observed(A, &body, t(2), t(3));
    apply(&f, 10, DaiAcctStatus::Interim, Some(Z));
    let before = f.rows(ACCOUNT_CF);
    f.observed(A, &body, t(1), t(4));
    let sessions: Vec<RadiusSession> = f
        .rows(SESSION_CF)
        .into_iter()
        .map(|(_, v)| super::super::super::deserialize(&v).unwrap())
        .collect();
    let record = &sessions[0].records[0];
    assert_eq!((record.evidence.first_seen, record.last_seen), (t(1), t(4)));
    let copies: Vec<_> = f
        .evidence()
        .into_iter()
        .filter(|(_, _, row)| row.body == body)
        .collect();
    assert_eq!(copies.len(), 2);
    assert!(
        copies
            .iter()
            .all(|(last, _, row)| *last == t(4) && row.first_seen == t(1))
    );
    assert_eq!(f.rows(ACCOUNT_CF), before);
}

fn product_spans(f: &Fixture, cf: &str) -> Vec<(i64, Option<i64>, bool)> {
    let mut spans: Vec<_> = f
        .rows(cf)
        .into_iter()
        .map(|(key, value)| {
            let mut reader = super::super::KeyReader::new(&key);
            reader.u32().unwrap();
            if cf == DEVICE_CF {
                reader.uuid().unwrap();
            } else {
                reader.str().unwrap();
                reader.ip().unwrap();
            }
            let start = reader.i64().unwrap();
            let row: RadiusAccountRow = super::super::super::deserialize(&value).unwrap();
            (start, row.end, row.end_estimated)
        })
        .collect();
    spans.sort_unstable();
    spans
}

fn radius_at(f: &Fixture, body: &DaiObservationBody, now: i64) {
    f.enqueue(A, body, NOON, NOON);
    f.store
        .apply_dai_slot(A, NOON, DAI_APPLY_DEFAULT_MAX_COUNT, now)
        .unwrap();
}

fn named_radius(n: i64, status: DaiAcctStatus) -> DaiObservationBody {
    let mut body = radius(m(n), status, Some(Y));
    if let DaiObservationBody::RadiusSession {
        user, session_id, ..
    } = &mut body
    {
        *user = format!("radius{n}");
        *session_id = format!("radius{n}");
    }
    body
}

#[test]
fn radius_shares_creation_cap_but_binds_existing_accounts_and_other_servers() {
    let f = setup();
    f.propose_realm(CUSTOMER, "CORP");
    let now = NOON + 8 * super::super::cursor::DAY;
    for n in 0..199 {
        f.enqueue(
            A,
            &DaiObservationBody::Ntlm {
                ip: ip(Z),
                workstation: "WS".into(),
                user: format!("ntlm{n}"),
                domain: "CORP".into(),
                success: true,
                server_ip: ip("10.0.0.241"),
            },
            NOON,
            NOON,
        );
    }
    f.store
        .apply_dai_slot(A, NOON, DAI_APPLY_DEFAULT_MAX_COUNT, now)
        .unwrap();
    assert_eq!(f.count("dai accounts"), 199);
    radius_at(&f, &named_radius(0, DaiAcctStatus::Start), now);
    assert_eq!(f.count("dai accounts"), 200);
    radius_at(&f, &named_radius(1, DaiAcctStatus::Start), now);
    assert_eq!(f.spans(Y), [(m(0), Some(m(1))), (m(1), None)]);
    assert_eq!(
        f.binding(Y, m(1)).evidence_kind,
        kind_number(Kind::RadiusSession)
    );
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
    assert_eq!(products(&f, DEVICE_CF).len(), 1);
    let sessions: Vec<RadiusSession> = f
        .rows(SESSION_CF)
        .into_iter()
        .map(|(_, v)| super::super::super::deserialize(&v).unwrap())
        .collect();
    assert!(sessions.iter().any(|s| s.records[0].account.is_none()));
    let mut existing = named_radius(2, DaiAcctStatus::Start);
    if let DaiObservationBody::RadiusSession { user, .. } = &mut existing {
        *user = "radius0".into();
    }
    radius_at(&f, &existing, now);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 2);
    assert_eq!(products(&f, DEVICE_CF).len(), 2);
    let mut independent = named_radius(3, DaiAcctStatus::Start);
    if let DaiObservationBody::RadiusSession { server_ip, .. } = &mut independent {
        *server_ip = ip("10.0.0.242");
    }
    radius_at(&f, &independent, now);
    assert_eq!(f.count("dai accounts"), 201);
    let counts = f
        .store
        .dai_collection_status(CUSTOMER, now)
        .unwrap()
        .account_cap_exceeded;
    assert_eq!(counts.len(), 1);
    assert_eq!(
        (counts[0].server_ip, counts[0].count),
        (ip("10.0.0.241"), 1)
    );
    assert_eq!(products(&f, ACCOUNT_CF).len(), 3);
    assert_eq!(products(&f, DEVICE_CF).len(), 3);
}

#[test]
fn radius_grace_has_no_count_and_cap_begins_at_the_seven_day_boundary() {
    let f = setup();
    let boundary = NOON - HOUR + 7 * super::super::cursor::DAY;
    for n in 0..201 {
        radius_at(&f, &named_radius(n, DaiAcctStatus::Stop), boundary - 1);
    }
    assert_eq!(f.count("dai accounts"), 201);
    assert_eq!(
        f.store
            .dai_collection_status(CUSTOMER, boundary - 1)
            .unwrap()
            .account_cap_exceeded,
        []
    );
    for n in 201..401 {
        radius_at(&f, &named_radius(n, DaiAcctStatus::Stop), boundary);
    }
    assert_eq!(f.count("dai accounts"), 401);
    radius_at(&f, &named_radius(401, DaiAcctStatus::Start), boundary + 1);
    assert_eq!(f.count("dai accounts"), 401);
    assert_eq!(f.spans(Y), [(m(401), None)]);
    assert!(products(&f, ACCOUNT_CF).is_empty());
    assert!(products(&f, DEVICE_CF).is_empty());
    let counts = f
        .store
        .dai_collection_status(CUSTOMER, boundary + 1)
        .unwrap()
        .account_cap_exceeded;
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].count, 1);
}

#[test]
fn ipless_interim_discovers_an_owner_from_the_session_start() {
    let f = setup();
    let mut body = radius(m(0), DaiAcctStatus::Start, None);
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &body, m(0), m(0));
    assert!(f.devices().is_empty());
    assert!(products(&f, DEVICE_CF).is_empty());
    f.applied(A, &Lease::ack(m(5), Z, 9));
    let bindings = f.rows("dai bindings");
    let device = f.owner(9);
    let id = Identifier::mac("02:00:00:00:00:09");
    f.dai()
        .write(|txn| {
            assert_eq!(
                f.dai()
                    .identifier_in(txn, CUSTOMER, &id)?
                    .unwrap()
                    .earlier_owners,
                []
            );
            Ok(())
        })
        .unwrap();
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut body {
        *time = m(10);
        *status = DaiAcctStatus::Interim;
    }
    f.observed(A, &body, m(10), m(10));
    assert_eq!(product_spans(&f, DEVICE_CF), [(m(0), None, false)]);
    assert_eq!(products(&f, DEVICE_CF)[0].device, Some(device));
    assert_eq!(f.device(device).last_seen, Some(m(10)));
    assert_eq!(f.rows("dai bindings"), bindings);
    assert!(products(&f, ACCOUNT_CF).is_empty());
    let session: RadiusSession =
        super::super::super::deserialize(&f.rows(SESSION_CF)[0].1).unwrap();
    assert!(session.records[0].account.is_some());
    assert_eq!(session.records[0].account, session.records[1].account);
}

#[test]
fn dhcp_first_same_device_radius_stop_preserves_the_original_binding() {
    let f = setup();
    f.applied(A, &Lease::ack(m(-1), Y, 9));
    let original = f.rows("dai bindings");
    let mut body = radius(m(0), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
        *calling_mac = Some([2, 0, 0, 0, 0, 9]);
    }
    f.observed(A, &body, m(0), m(0));
    if let DaiObservationBody::RadiusSession { time, status, .. } = &mut body {
        *time = m(10);
        *status = DaiAcctStatus::Stop;
    }
    f.observed(A, &body, m(10), m(10));
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
        }
        // Byte equality includes start, last_strong, server_id and inactivity.
        assert_eq!(f.rows("dai bindings"), original);
        assert_eq!(f.spans(Y), [(m(-1), None)]);
        for cf in [ACCOUNT_CF, DEVICE_CF] {
            assert_eq!(product_spans(&f, cf), [(m(0), Some(m(10)), false)]);
        }
        let session: RadiusSession =
            super::super::super::deserialize(&f.rows(SESSION_CF)[0].1).unwrap();
        assert!(session.records[0].account.is_some());
        assert_eq!(session.records[0].account, session.records[1].account);
    }
}

#[test]
fn retention_before_ipless_discovery_never_restores_a_deleted_account() {
    use super::super::account::account_key;

    /// The default history period.
    const RADIUS_AGE: i64 = 180 * DAY;

    for late_user in ["bob@example.test", "carol@example.test"] {
        let f = setup();
        let mut body = radius(m(0), DaiAcctStatus::Start, None);
        if let DaiObservationBody::RadiusSession { calling_mac, .. } = &mut body {
            *calling_mac = Some([2, 0, 0, 0, 0, 9]);
        }
        f.observed(A, &body, m(0), m(0));
        if let DaiObservationBody::RadiusSession {
            time, status, user, ..
        } = &mut body
        {
            *time = m(5);
            *status = DaiAcctStatus::Interim;
            *user = "bob@example.test".into();
        }
        f.observed(A, &body, m(5), m(5));
        let session: RadiusSession =
            super::super::super::deserialize(&f.rows(SESSION_CF)[0].1).unwrap();
        let deleted = session.records[0].account.unwrap();
        let retained = session.records[1].account.unwrap();
        assert!(f.devices().is_empty());
        assert_eq!(f.bindings(), []);
        for cf in [ACCOUNT_CF, DEVICE_CF] {
            assert!(products(&f, cf).is_empty());
        }
        let exists = |account| {
            f.rows("dai accounts")
                .iter()
                .any(|(key, _)| key.as_ref() == account_key(CUSTOMER, account))
        };
        let now = m(2) + RADIUS_AGE;
        f.store.dai().apply_whole_retention(now).unwrap();
        assert!(!exists(deleted));
        assert!(exists(retained));
        assert_eq!(f.count(SESSION_CF), 1);
        f.applied(A, &Lease::ack(now, Z, 9));
        if let DaiObservationBody::RadiusSession { time, user, .. } = &mut body {
            *time = m(3) + RADIUS_AGE;
            *user = late_user.into();
        }
        radius_at(&f, &body, m(3) + RADIUS_AGE);
        assert!(!exists(deleted));
        assert!(!products(&f, DEVICE_CF).is_empty());
        for cf in [ACCOUNT_CF, DEVICE_CF] {
            assert!(products(&f, cf).iter().all(|row| exists(row.account)));
        }
        let session: RadiusSession =
            super::super::super::deserialize(&f.rows(SESSION_CF)[0].1).unwrap();
        assert_eq!(session.records[0].account, Some(deleted));
        assert_eq!(session.records[1].account, Some(retained));
        assert!(
            products(&f, DEVICE_CF).iter().any(|row| {
                row.account == retained && row.end == Some(m(65)) && row.end_estimated
            })
        );
        // When the late record changes user, B is stale by last_seen but its
        // original unexpired product still protects it from retention.
        f.store
            .dai()
            .apply_whole_retention(m(6) + RADIUS_AGE)
            .unwrap();
        assert!(exists(retained));
        assert!(
            products(&f, DEVICE_CF)
                .iter()
                .all(|row| exists(row.account))
        );
    }
}

/// Sets the history period of [`CUSTOMER`].
fn keep_days(f: &Fixture, days: i64) {
    f.update_settings(|update| {
        update.history_retention_days = Some(u32::try_from(days).unwrap());
    });
}

#[test]
fn a_late_record_writes_the_products_within_the_customers_period_only() {
    for days in [90, 365] {
        // A session that ended exactly the period ago, and one a nanosecond
        // earlier.
        for (early, written) in [(0, 1), (1, 0)] {
            let f = setup();
            keep_days(&f, days);
            let (start, end) = (m(0), m(10) - early);
            let now = m(10) + days * DAY;
            for (time, status) in [(start, DaiAcctStatus::Start), (end, DaiAcctStatus::Stop)] {
                let body = radius(time, status, Some(Y));
                f.enqueue(A, &body, time, time);
                f.store
                    .apply_dai_slot(
                        A,
                        slot_floor(time).unwrap(),
                        DAI_APPLY_DEFAULT_MAX_COUNT,
                        now,
                    )
                    .unwrap();
            }
            assert_eq!(f.count(SESSION_CF), 1);
            for cf in [ACCOUNT_CF, DEVICE_CF] {
                let ends: Vec<_> = products(&f, cf).iter().map(|row| row.end).collect();
                assert_eq!(ends, vec![Some(end); written], "{cf}, {days} days");
            }
            // Retention at the same time agrees.
            f.retention(now);
            for cf in [ACCOUNT_CF, DEVICE_CF] {
                assert_eq!(products(&f, cf).len(), written, "{cf}, {days} days");
            }
        }
    }
}

#[test]
fn a_recomputation_writes_the_products_within_the_customers_period_only() {
    for days in [90, 365] {
        let f = setup();
        keep_days(&f, days);
        apply(&f, 0, DaiAcctStatus::Start, Some(Y));
        apply(&f, 10, DaiAcctStatus::Stop, Some(Y));
        for (now, written) in [(m(10) + days * DAY, 1), (m(10) + days * DAY + 1, 0)] {
            replay_at(&f, Y, now);
            for cf in [ACCOUNT_CF, DEVICE_CF] {
                assert_eq!(products(&f, cf).len(), written, "{cf}, {days} days");
            }
        }
        assert_eq!(f.count(SESSION_CF), 1);
    }
}

#[test]
fn declared_radius_address_keeps_accounts_without_device_bindings_on_replay() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                owner_device: None,
                site,
                ip: ip(Y),
                memo: String::new(),
            }],
            m(1),
        )
        .unwrap();
    apply(&f, 2, DaiAcctStatus::Interim, Some(Y));
    replay(&f, Y);
    assert_eq!(f.spans(Y), vec![(m(0), Some(m(1)))]);
    assert_eq!(products(&f, ACCOUNT_CF).len(), 1);
    assert_eq!(products(&f, DEVICE_CF).len(), 1);
    assert_eq!(products(&f, ACCOUNT_CF)[0].end, None);
    assert_eq!(products(&f, ACCOUNT_CF)[0].last, m(2));
}

#[test]
fn shared_declaration_remains_non_estimated_after_radius_stop() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                owner_device: None,
                site,
                ip: ip(Y),
                memo: String::new(),
            }],
            m(1),
        )
        .unwrap();
    apply(&f, 2, DaiAcctStatus::Stop, Some(Y));
    for recompute in [false, true] {
        if recompute {
            replay(&f, Y);
        }
        let row = f.binding(Y, m(0));
        assert_eq!(row.end, Some(m(1)));
        assert!(!row.end_estimated);
        assert!(!row.exclusion_close);
        assert_eq!(products(&f, ACCOUNT_CF)[0].end, Some(m(2)));
    }
}

#[test]
fn radius_certainty_is_high_only_before_its_estimated_tail() {
    let f = setup();
    apply(&f, 0, DaiAcctStatus::Start, Some(Y));
    read_tests::collecting(&f, A, NOON + DAY);
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let expiry = f.binding(Y, m(0)).effective_end();
    for when in [
        crate::DaiResolveWhen::At(m(1)),
        crate::DaiResolveWhen::Window {
            from: m(0),
            to: m(1),
        },
    ] {
        let item = crate::DaiResolveItem {
            sensors: Vec::new(),
            channels: Vec::new(),
            site: Some(site.clone()),
            ip: ip(Y),
            when,
        };
        for (now, expected) in [(m(2), DaiCertainty::High), (expiry + 1, DaiCertainty::Low)] {
            let result = f
                .store
                .dai_resolve(
                    CUSTOMER,
                    std::slice::from_ref(&item),
                    crate::DaiResolveOptions {
                        with_explanation: false,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap()
                .remove(0)
                .unwrap();
            assert_eq!(result.kind, DaiSubjectKind::Device);
            assert_eq!(result.certainty, Some(expected));
        }
    }
    assert_eq!(f.binding(Y, m(0)).lease_end, None);
}

#[test]
fn shared_radius_sessions_do_not_displace_accounts_and_resume_after_undeclaration() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                owner_device: None,
                site,
                ip: ip(Y),
                memo: String::new(),
            }],
            m(0),
        )
        .unwrap();
    apply(&f, 1, DaiAcctStatus::Start, Some(Y));
    let mut other = radius(m(2), DaiAcctStatus::Start, Some(Y));
    if let DaiObservationBody::RadiusSession {
        session_id,
        user,
        calling_mac,
        ..
    } = &mut other
    {
        *session_id = "other-session".into();
        *user = "bob@example.test".into();
        *calling_mac = Some([0, 0, 0, 0, 0, 8]);
    }
    f.observed(A, &other, m(2), m(2));
    for cf in [ACCOUNT_CF, DEVICE_CF] {
        let rows = products(&f, cf);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.end.is_none()));
    }
    assert_eq!(f.spans(Y), Vec::new());
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], m(3))
        .unwrap();
    apply(&f, 4, DaiAcctStatus::Interim, Some(Y));
    // A late record within the past declaration must not reopen a binding.
    apply(&f, 2, DaiAcctStatus::Interim, Some(Y));
    assert_eq!(f.spans(Y), [(m(4), None)]);
    let accounts = f.rows(ACCOUNT_CF);
    let devices = f.rows(DEVICE_CF);
    replay(&f, Y);
    assert_eq!(f.spans(Y), [(m(4), None)]);
    assert_eq!(f.rows(ACCOUNT_CF), accounts);
    assert_eq!(f.rows(DEVICE_CF), devices);
}
