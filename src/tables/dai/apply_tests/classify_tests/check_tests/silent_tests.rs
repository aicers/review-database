//! Tests of `device_silent`: which devices it judges, when a device was heard, what the
//! sensors have to have watched, and when a match stays.

use review_protocol::types::DaiHostOsFamily;

use super::super::super::super::{
    cut_slot::{CutSlotRow, cut_slot_key},
    endpoint::{ReportRow, endpoint_key},
    ip_sent::{SENT_KINDS, ip_sent_key},
};
use super::*;
use crate::{
    ChannelMember, DaiAuditPolicyState, DaiConflictCandidate, DaiEndpointHardware,
    DaiInferenceEvidence,
    tables::{DAI_BINDINGS, DAI_CUT_SLOTS, DAI_ENDPOINT_REPORTS, DAI_FIXED_IPS, DAI_IP_SENT},
};

const SILENT: Check = Check::DeviceSilent;
const SLOT: i64 = 5 * MINUTE;
const ENDPOINT: u16 = 0xe0;

/// Returns the time `hours` hours before [`NOW`].
fn ago(hours: i64) -> i64 {
    NOW - hours * HOUR
}

/// A store whose customer has a default site, a learning period that ended long ago, and
/// cursors of A and B since then. The checks were evaluated once, with no device there.
fn watching() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    enable(&f.store, ago(60 * 24));
    f.store
        .dai_cursors(&[A.to_string(), B.to_string()], ago(60 * 24))
        .unwrap();
    f.evaluate_checks(ago(50 * 24));
    f
}

/// Returns the address of device `n` of [`Fixture::fifty`].
fn addr_of(n: u16) -> String {
    format!("10.1.0.{n}")
}

fn channel(input_port: &str) -> ChannelMember {
    ChannelMember {
        sensor: A.to_string(),
        input_port: input_port.to_string(),
        channel_vlan: None,
    }
}

fn client(addr: &str) -> DaiObservationBody {
    DaiObservationBody::IpActivity {
        ip: ip(addr),
        side: DaiSide::Client,
    }
}

impl Fixture {
    /// Leaves `sensor` as if every slot up to `to` were stored, the last with a record at
    /// `to`.
    fn watch(&self, sensor: &str, to: i64) {
        self.read_up_to(sensor, to);
        let dai = self.dai();
        dai.write(|txn| {
            let mut state = dai.sensor_state_for_update(txn, sensor)?;
            state.last_record_time = Some(to);
            dai.put_sensor_state(txn, sensor, &state)
        })
        .unwrap();
    }

    /// Sets the cursors of `sensor` that count to `cursor`.
    fn read_up_to(&self, sensor: &str, cursor: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            for kind in SENT_KINDS {
                let mut row = dai.cursor_in(txn, sensor, kind)?.unwrap();
                row.cursor = cursor;
                dai.put_cursor(txn, sensor, kind, &row)?;
            }
            Ok(())
        })
        .unwrap();
    }

    /// Records that `sensor` heard `addr` at `site` last at `time`.
    fn hear(&self, sensor: &str, site: &str, addr: &str, time: i64) {
        let key = ip_sent_key(CUSTOMER, site, ip(addr), sensor);
        self.put(DAI_IP_SENT, &key, &time);
    }

    /// Stores a slot of `sensor` with `bodies`, each seen a minute after its start, and
    /// the last record time `last`.
    fn send(&self, sensor: &str, slot: i64, bodies: &[DaiObservationBody], last: i64) {
        for kind in [Kind::IpActivity, Kind::Service, Kind::DnsName] {
            let observations = bodies
                .iter()
                .filter(|body| super::super::super::super::observation::body_kind(body) == kind)
                .map(|body| DaiObservation {
                    first_seen: slot,
                    last_seen: slot + MINUTE,
                    count: 1,
                    body: body.clone(),
                    channel: None,
                })
                .collect();
            let batch = DaiObservationBatch {
                restore_generation: self.store.dai_restore_generation().unwrap(),
                config_epoch: self.store.dai_sensor_config_epoch(sensor).unwrap(),
                network_digest: dai_network_digest(None).unwrap().digest,
                sensor: sensor.to_string(),
                kind,
                slot_start: slot,
                slot_len_secs: 300,
                send_id: rand::random(),
                part: 0,
                part_count: 1,
                observations,
                last_record_time: Some(last),
                late_slots: Vec::new(),
                reextract_mark: None,
                lost_before: None,
                counted_from: slot,
                left_out: 0,
                left_out_one_device: 0,
            };
            let outcome = self
                .store
                .store_dai_observations(&batch, slot + 2 * SLOT)
                .unwrap();
            assert!(matches!(outcome, DaiStoreOutcome::Stored { .. }));
        }
    }

    /// Adds critical device 1, bound to [`ADDR`] at the default site for 50 days.
    fn one(&self) -> Uuid {
        let device = self.add_critical([1])[0];
        self.bind_on(device, &self.first_site(), ADDR, ago(50 * 24), None);
        device
    }

    /// Adds 50 critical devices, numbered from 1 and each bound to its [`addr_of`] at
    /// `site` for 50 days.
    fn fifty(&self, site: &str) -> Vec<Uuid> {
        let devices = self.add_critical(1..=50);
        for (n, device) in (1..).zip(&devices) {
            self.bind_on(*device, site, &addr_of(n), ago(50 * 24), None);
        }
        devices
    }

    /// Records that `sensor` heard all of [`fifty`](Self::fifty) at `site` at `time`.
    fn hear_fifty(&self, sensor: &str, site: &str, time: i64) {
        for n in 1..=50 {
            self.hear(sensor, site, &addr_of(n), time);
        }
    }

    /// Evaluates at `now` and returns how many devices match and how many are not judged
    /// for each reason.
    fn silent_counts(&self, now: i64) -> (usize, Vec<(NotJudged, usize)>) {
        self.evaluate_checks(now);
        let evaluation = self.evaluation(SILENT);
        assert_eq!(evaluation.matches, self.stored_matches(SILENT).len());
        (
            evaluation.matches,
            evaluation.not_judged.into_iter().collect(),
        )
    }

    /// Evaluates every hour of `times`, both ends included, with `before` called first,
    /// and asserts that nothing matches.
    fn assert_none_reported(&self, times: (i64, i64), before: impl Fn(i64)) {
        let mut now = times.0;
        while now <= times.1 {
            before(now);
            assert_eq!(
                self.silent_counts(now).0,
                0,
                "{} hours",
                (now - times.0) / HOUR
            );
            now += HOUR;
        }
    }

    /// Returns the first match time and the last heard time of the match of `device`.
    fn silence(&self, device: Uuid) -> Option<(i64, i64)> {
        let row = self.stored_matches(SILENT).remove(&device)?;
        match row.reason {
            DaiCheckReason::DeviceSilent { last_heard } => Some((row.first_matched_at, last_heard)),
            other => panic!("not of a silent device: {other:?}"),
        }
    }

    /// Returns the devices the feed says fell silent, in order.
    fn silences_reported(&self) -> Vec<Uuid> {
        let mut changes = self.reported();
        changes.retain(|(check, _)| *check == SILENT);
        changes.into_iter().map(|(_, device)| device).collect()
    }

    /// Stores that the latest status report of `n`, an endpoint of a device, was received
    /// at `time`.
    fn status_report(&self, n: u16, time: i64) {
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
        self.put(DAI_ENDPOINT_REPORTS, &endpoint_key(CUSTOMER, uuid(n)), &row);
    }

    /// Creates a site at `time` that lists `sensors` and `channels`.
    fn site_of(
        &self,
        name: &str,
        sensors: &[&str],
        channels: &[ChannelMember],
        time: i64,
    ) -> String {
        let sensors: Vec<String> = sensors.iter().map(ToString::to_string).collect();
        self.dai()
            .create_site(CUSTOMER, name, &sensors, channels, &time)
            .unwrap()
    }

    /// Gives the sensor A to `customer` at `time`.
    fn give_a_to(&self, customer: u32, time: i64) {
        let mut nodes = self.store.node_map();
        nodes.set_clock(time);
        let node = nodes
            .iter(rocksdb::Direction::Forward, None)
            .map(Result::unwrap)
            .find(|node| node.name == "a")
            .unwrap();
        let old = crate::NodeUpdate::from(node.clone());
        let mut new = crate::NodeUpdate::from(node.clone());
        new.profile.as_mut().unwrap().customer_id = customer;
        nodes.update(node.id, &old, &new).unwrap();
    }
}

// ---- The devices ----

#[test]
fn a_critical_device_matches_once_its_sensor_watched_for_the_hours() {
    let f = watching();
    let device = f.one();
    let site = f.first_site();
    f.watch(A, NOW);
    assert_eq!(f.verdict(SILENT, NOW), "never_heard");
    f.hear(A, &site, ADDR, ago(23));
    assert_eq!(f.verdict(SILENT, NOW), "none");
    f.hear(A, &site, ADDR, ago(24) + 1);
    assert_eq!(f.verdict(SILENT, NOW), "none");
    for time in [ago(24), ago(25)] {
        f.hear(A, &site, ADDR, time);
        assert_eq!(f.first_verdict(SILENT, NOW), "match");
        assert_eq!(f.silence(device), Some((NOW, time)));
    }
    // The watched time counts, not the time of the evaluation.
    for (watched, verdict) in [(24 * HOUR, "match"), (24 * HOUR - 1, "sensor_data_missing")] {
        f.watch(A, ago(25) + watched);
        assert_eq!(f.first_verdict(SILENT, NOW), verdict);
    }
    f.watch(A, NOW);
    for (hours, verdict) in [(1, "match"), (25, "match"), (26, "none"), (720, "none")] {
        configure(&f.store, |c| c.device_silent.hours = hours).unwrap();
        assert_eq!(f.verdict(SILENT, NOW), verdict, "{hours} hours");
    }
}

#[test]
fn only_critical_devices_and_on_request_servers_are_judged() {
    let f = watching();
    let device = f.one();
    f.watch(A, NOW);
    f.hear(A, &f.first_site(), ADDR, ago(25));
    let server = |grade| Values {
        kind: Some((DaiDeviceType::Server, grade)),
        ..Values::default()
    };
    f.classify_as(device, server(HIGH));
    for (criticality, verdict) in [
        (Some(DaiCriticality::Critical), "match"),
        (Some(DaiCriticality::Normal), "none"),
        (Some(DaiCriticality::Low), "none"),
        (None, "none"),
    ] {
        f.alter(device, |row| row.criticality = criticality);
        assert_eq!(f.verdict(SILENT, NOW), verdict);
    }

    configure(&f.store, |c| c.device_silent.include_servers = true).unwrap();
    let claim = |value| DaiConflictCandidate {
        value,
        grade: DaiConfidence::High,
        evidence: DaiInferenceEvidence {
            input: DaiInputKind::Ssdp,
            rule_id: None,
            observed: String::new(),
        },
    };
    let conflict = DaiDeviceClassification {
        device_type: DaiInferredField {
            conflict: vec![claim(DaiDeviceType::Server), claim(DaiDeviceType::Printer)],
            ..DaiInferredField::default()
        },
        ..Values::default().into()
    };
    let workstation = Values {
        kind: Some((DaiDeviceType::Workstation, SET)),
        ..Values::default()
    };
    for (floor, values, verdict) in [
        (DaiGradeFloor::Medium, server(MEDIUM).into(), "match"),
        (DaiGradeFloor::Medium, server(LOW).into(), "none"),
        (DaiGradeFloor::Medium, conflict, "none"),
        (DaiGradeFloor::Medium, workstation.into(), "none"),
        (DaiGradeFloor::High, server(MEDIUM).into(), "none"),
        (DaiGradeFloor::High, server(HIGH).into(), "match"),
        (DaiGradeFloor::High, server(SET).into(), "match"),
    ] {
        configure(&f.store, |c| c.device_silent.grade_floor = floor).unwrap();
        f.classify_as(device, values);
        assert_eq!(f.first_verdict(SILENT, NOW), verdict, "{floor:?}");
    }
    // Whatever its type, a critical one is.
    f.classify_as(device, workstation);
    f.alter(device, |row| {
        row.criticality = Some(DaiCriticality::Critical);
    });
    assert_eq!(f.verdict(SILENT, NOW), "match");
    f.alter(device, |row| row.verdict = Verdict::Ignored);
    assert_eq!(f.verdict(SILENT, NOW), "none");
    f.alter(device, |row| {
        row.verdict = Verdict::Observed;
        row.activity = Activity::NotSeen;
    });
    assert_eq!(f.verdict(SILENT, NOW), "none");
}

#[test]
fn what_others_send_to_a_device_does_not_count_and_an_answer_does() {
    let start = ago(26);
    let service = DaiObservationBody::Service {
        server_ip: ip(ADDR),
        port: 443,
        proto: 6,
        external_client: false,
    };
    let reached = DaiObservationBody::IpActivity {
        ip: ip(ADDR),
        side: DaiSide::Server,
    };
    let still_asked_for = [reached, dns("server.example", ADDR), client("10.9.9.9")];
    for (last, bodies, verdict) in [
        ("a connection to it", &still_asked_for[..], "match"),
        ("an answer", &[service][..], "none"),
        ("a connection of its own", &[client(ADDR)], "none"),
    ] {
        let f = watching();
        f.one();
        f.watch(A, start);
        f.send(A, start, &[client(ADDR)], start + SLOT);
        f.watch(A, ago(1));
        f.send(A, ago(1), bodies, ago(1) + SLOT);
        f.watch(A, NOW);
        assert_eq!(f.verdict(SILENT, NOW), verdict, "{last}");
    }
}

// ---- The endpoints ----

#[test]
fn a_status_report_shows_that_the_device_is_well() {
    let f = watching();
    let device = f.one();
    f.watch(A, NOW);
    let last = ago(100);
    f.hear(A, &f.first_site(), ADDR, last);
    f.alter(device, |row| {
        row.identifiers.push(Identifier::endpoint(uuid(ENDPOINT)));
    });
    // An endpoint without a report changes nothing.
    assert_eq!(f.first_verdict(SILENT, NOW), "match");
    let day = 24 * HOUR;
    for (time, verdict) in [
        (ago(1), "none"),
        (NOW - day, "none"),
        (NOW - day - 1, "sensor_data_missing"),
        (last + day + 1, "sensor_data_missing"),
        (last + day, "match"),
        (last - day, "match"),
    ] {
        f.status_report(ENDPOINT, time);
        assert_eq!(f.first_verdict(SILENT, NOW), verdict, "{}", NOW - time);
    }
    // A device no sensor ever heard.
    let dai = f.dai();
    dai.delete_prefix(&dai.ip_sent, &[]).unwrap();
    f.status_report(ENDPOINT, ago(1));
    assert_eq!(f.first_verdict(SILENT, NOW), "none");
    f.status_report(ENDPOINT, ago(25));
    assert_eq!(f.first_verdict(SILENT, NOW), "never_heard");
}

#[test]
fn devices_whose_endpoints_reported_long_after_a_sensor_heard_them_are_not_reported() {
    let f = watching();
    let site = f.first_site();
    let devices = f.fifty(&site);
    f.hear_fifty(A, &site, ago(5 * 24));
    for (n, device) in (0x100..).zip(devices) {
        f.alter(device, |row| {
            row.identifiers.push(Identifier::endpoint(uuid(n)));
        });
        f.status_report(n, ago(24));
    }
    f.assert_none_reported((ago(12), NOW + 48 * HOUR), |now| f.watch(A, now));
    assert_eq!(
        f.silent_counts(NOW + 49 * HOUR),
        (0, vec![(NotJudged::SensorDataMissing, 50)])
    );
}

// ---- When a device was heard ----

/// A case of when a device was heard: its name; the bindings, each with its device, its
/// address, and how many hours ago it started and ended; how many hours ago the address was
/// heard, and how many the device was.
type Case<'a> = (
    &'a str,
    Vec<(Uuid, &'a str, i64, Option<i64>)>,
    i64,
    Option<i64>,
);

/// Returns when the only device there is was last heard, `None` if it never was.
fn last_heard(f: &Fixture, device: Uuid) -> Option<i64> {
    let verdict = f.first_verdict(SILENT, NOW);
    let silence = f.silence(device).map(|(_, last)| last);
    assert_eq!(verdict == "never_heard", silence.is_none(), "{verdict}");
    silence
}

#[test]
#[allow(clippy::too_many_lines)] // One table of cases.
fn a_time_counts_as_far_as_the_address_was_that_of_the_device() {
    const V6: &str = "2001:db8::1";
    let other_addr = "10.0.0.2";
    let other = uuid(0x99);
    let f = watching();
    configure(&f.store, |c| c.device_silent.hours = 1).unwrap();
    f.watch(A, NOW);
    let device = f.add_critical([1])[0];
    let site = f.first_site();
    let cases: Vec<Case> = vec![
        ("still open", vec![(device, ADDR, 100, None)], 50, Some(50)),
        (
            "at its start",
            vec![(device, ADDR, 100, None)],
            100,
            Some(100),
        ),
        (
            "before its start",
            vec![(device, ADDR, 100, None)],
            101,
            None,
        ),
        ("ended", vec![(device, ADDR, 100, Some(60))], 50, Some(50)),
        (
            "ended by a new holder",
            vec![(device, ADDR, 100, Some(60)), (other, ADDR, 60, None)],
            50,
            Some(60),
        ),
        (
            "a new holder that is gone too",
            vec![(device, ADDR, 100, Some(60)), (other, ADDR, 58, Some(55))],
            50,
            Some(60),
        ),
        (
            "an earlier holder",
            vec![(other, ADDR, 100, Some(80)), (device, ADDR, 80, Some(60))],
            50,
            Some(50),
        ),
        (
            "heard before the new holder",
            vec![(device, ADDR, 100, Some(60)), (other, ADDR, 60, None)],
            70,
            Some(70),
        ),
        (
            "another address at once",
            vec![
                (device, ADDR, 100, Some(60)),
                (device, other_addr, 60, None),
            ],
            50,
            Some(60),
        ),
        (
            "another address later",
            vec![
                (device, ADDR, 100, Some(60)),
                (device, other_addr, 55, None),
            ],
            50,
            Some(60),
        ),
        (
            "another address before",
            vec![
                (device, ADDR, 100, Some(60)),
                (device, other_addr, 70, None),
            ],
            50,
            Some(50),
        ),
        (
            "an address of the other IP version",
            vec![(device, ADDR, 100, Some(60)), (device, V6, 55, None)],
            50,
            Some(50),
        ),
        (
            "again on the same address",
            vec![
                (device, ADDR, 100, Some(60)),
                (other, ADDR, 60, Some(55)),
                (device, ADDR, 55, None),
            ],
            50,
            Some(50),
        ),
        (
            "heard while another had it",
            vec![
                (device, ADDR, 100, Some(60)),
                (other, ADDR, 60, Some(55)),
                (device, ADDR, 55, None),
            ],
            57,
            Some(60),
        ),
    ];
    for (name, bindings, heard, expected) in cases {
        f.clear_bindings();
        for (holder, addr, start, end) in bindings {
            f.bind_on(holder, &site, addr, ago(start), end.map(ago));
        }
        f.hear(A, &site, ADDR, ago(heard));
        assert_eq!(last_heard(&f, device), expected.map(ago), "{name}");
    }

    // Fixed for another device since.
    f.clear_bindings();
    f.bind_on(device, &site, ADDR, ago(100), Some(ago(60)));
    f.hear(A, &site, ADDR, ago(50));
    let key = address_key(CUSTOMER, &site, ip(ADDR));
    f.put(DAI_FIXED_IPS, &key, &other);
    assert_eq!(last_heard(&f, device), Some(ago(60)));
    // Fixed for the device itself: the whole time counts, whatever else there is.
    f.put(DAI_FIXED_IPS, &key, &device);
    f.alter(device, |row| {
        row.fixed_ips.insert((site.clone(), ip(ADDR)));
    });
    f.bind_on(other, &site, ADDR, ago(60), None);
    assert_eq!(last_heard(&f, device), Some(ago(50)));
    f.clear_bindings();
    f.hear(A, &site, ADDR, ago(40 * 24));
    assert_eq!(last_heard(&f, device), Some(ago(40 * 24)));
}

#[test]
fn an_address_that_was_fixed_for_another_device_is_not_heard_for_the_earlier_one() {
    let f = watching();
    configure(&f.store, |c| c.device_silent.hours = 1).unwrap();
    f.watch(A, NOW);
    let device = f.add_critical([1])[0];
    let site = f.first_site();
    // Sets the addresses fixed for the device of `asset` at `time`.
    let fix = |asset: &str, addrs: &[&str], time: i64| -> Uuid {
        let row = DaiImportRow {
            asset_id: asset.to_string(),
            fixed_ips: addrs.iter().map(|a| (site.clone(), ip(a))).collect(),
            ..DaiImportRow::default()
        };
        match f.dai().import_devices(CUSTOMER, &[row], &time).unwrap()[0] {
            DaiImportOutcome::Created { device } | DaiImportOutcome::Updated { device } => device,
            ref other => panic!("{other:?}"),
        }
    };
    let bind = || {
        f.clear_bindings();
        f.bind_on(device, &site, ADDR, ago(100), Some(ago(60)));
    };
    bind();
    f.hear(A, &site, ADDR, ago(50));

    // Taken away before the binding ended.
    fix("early", &[ADDR], ago(90));
    fix("early", &[], ago(70));
    assert_eq!(last_heard(&f, device), Some(ago(50)));

    // The other one had it from two hours after the end on, and sent something.
    let other = fix("other", &[ADDR], ago(58));
    assert_eq!(last_heard(&f, device), Some(ago(60)));
    f.evaluate_checks(NOW);
    let (match_before, reports) = (f.silence(device), f.silences_reported());
    assert!(match_before.is_some());
    // Once it is taken away, and also if it was given and taken again, nothing changes.
    fix("other", &["10.0.0.2"], ago(40));
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.silence(device), match_before);
    assert_eq!(f.silences_reported(), reports);
    assert_eq!(last_heard(&f, device), Some(ago(60)));
    fix("other", &[ADDR], ago(30));
    fix("other", &[], ago(20));
    assert_eq!(last_heard(&f, device), Some(ago(60)));

    // It turns out to be the same device. The merge decides the bindings anew.
    let context = DaiDeviceContextEdit::default();
    f.store
        .merge_dai_devices(CUSTOMER, device, &[other], &context)
        .unwrap();
    bind();
    assert_eq!(last_heard(&f, device), Some(ago(50)));
    // Of two that lost it, one that is another device counts.
    fix("third", &[ADDR], ago(19));
    fix("third", &[], ago(18));
    assert_eq!(last_heard(&f, device), Some(ago(60)));
}

#[test]
fn the_same_address_at_two_sites_is_two_addresses() {
    let f = watching();
    configure(&f.store, |c| c.device_silent.hours = 1).unwrap();
    let site = f.first_site();
    let branch = f.site_of("Branch", &[B], &[], ago(59 * 24));
    f.watch(A, NOW);
    f.watch(B, NOW);
    let device = f.add_critical([1])[0];
    f.bind_on(device, &site, ADDR, ago(100), Some(ago(60)));
    f.hear(A, &site, ADDR, ago(50));
    f.hear(B, &branch, ADDR, ago(10));
    // What is heard, and who has the address, at the other site makes no difference.
    f.bind_on(uuid(0x99), &branch, ADDR, ago(60), None);
    assert_eq!(last_heard(&f, device), Some(ago(50)));
    // The device itself there does: it left the address.
    f.clear_bindings();
    f.bind_on(device, &site, ADDR, ago(100), Some(ago(60)));
    f.bind_on(device, &branch, ADDR, ago(55), None);
    assert_eq!(last_heard(&f, device), Some(ago(10)));
    f.hear(B, &branch, ADDR, ago(56));
    assert_eq!(last_heard(&f, device), Some(ago(60)));
}

#[test]
fn a_device_whose_evidence_ran_out_is_heard_at_its_address() {
    let f = watching();
    let device = f.one();
    let site = f.first_site();
    f.watch(A, NOW);
    // The binding ended two days after it was last renewed, as one of ArpPair does once
    // the kind is off. Nothing or retention wrote the end.
    let key = binding_key(CUSTOMER, &site, ip(ADDR), ago(50 * 24));
    let mut row = f.binding(ADDR, ago(50 * 24));
    row.last_strong = ago(30 * 24);
    row.inactivity = 2 * DAY;
    let end = ago(28 * 24);
    for (stored, estimated) in [(None, false), (Some(end), true)] {
        (row.end, row.end_estimated) = (stored, estimated);
        f.put(DAI_BINDINGS, &key, &row);
        f.hear(A, &site, ADDR, ago(1));
        assert_eq!(f.first_verdict(SILENT, NOW), "none");
        f.hear(A, &site, ADDR, ago(25));
        assert_eq!(f.first_verdict(SILENT, NOW), "match");
        assert_eq!(f.silence(device), Some((NOW, ago(25))));
    }
    // Once another device has the address, what is heard there is not of this one.
    f.bind_on(uuid(0x99), &site, ADDR, ago(48), None);
    f.hear(A, &site, ADDR, ago(1));
    assert_eq!(f.first_verdict(SILENT, NOW), "match");
    assert_eq!(f.silence(device), Some((NOW, end)));
}

// ---- The sensors ----

#[test]
fn an_outage_of_the_only_sensor_reports_no_device_and_counts_for_none() {
    let f = watching();
    let site = f.first_site();
    f.fifty(&site);
    // Each is heard within the hour before the sensor stops, four or five in a slot.
    let stop = ago(5 * 24);
    f.watch(A, stop - HOUR);
    for slot in 0..12 {
        let bodies: Vec<_> = (1..=50)
            .filter(|n| i64::from(*n) % 12 == slot)
            .map(|n| client(&addr_of(n)))
            .collect();
        let start = stop - HOUR + slot * SLOT;
        f.send(A, start, &bodies, start + SLOT);
    }
    let back = stop + 3 * DAY;
    f.assert_none_reported((stop, back), |_| {});
    assert_eq!(
        f.silent_counts(back),
        (0, vec![(NotJudged::SensorDataMissing, 50)])
    );
    // It is back, and the agent has read nothing of the time without records yet.
    f.send(A, stop, &[], back + MINUTE);
    f.assert_none_reported((back + 5 * MINUTE, back + 5 * MINUTE), |_| {});
    let resumed = back + MINUTE;
    f.assert_none_reported((resumed, resumed + 22 * HOUR), |now| f.watch(A, now));
    // Those heard an hour before it stopped, less a minute, come first.
    let first = resumed + 23 * HOUR + MINUTE;
    f.watch(A, first - 1);
    assert_eq!(f.silent_counts(first).0, 0);
    f.watch(A, first);
    assert_eq!(f.silent_counts(first).0, 4);
    f.watch(A, resumed + 24 * HOUR);
    assert_eq!(f.silent_counts(resumed + 24 * HOUR), (50, vec![]));
    assert_eq!(f.silences_reported().len(), 50);
}

#[test]
fn a_sensor_that_moved_to_another_customer_reports_no_device() {
    let moved = ago(20 * 24);
    // Whether another sensor is in the site, and whether the site lists the sensor.
    for (with_other, is_listed) in [(false, false), (true, false), (false, true), (true, true)] {
        let f = watching();
        let site = if is_listed {
            let sensors = if with_other { &[A, B][..] } else { &[A] };
            f.site_of("Branch", sensors, &[], ago(59 * 24))
        } else {
            f.first_site()
        };
        let devices = f.fifty(&site);
        f.hear_fifty(A, &site, moved - MINUTE);
        f.watch(A, moved);
        f.watch(B, moved);
        f.give_a_to(OTHER, moved);
        let returned = moved + 5 * DAY;
        // The records of the new customer keep coming.
        let both = |now| {
            f.watch(A, now);
            f.watch(B, now);
        };
        f.assert_none_reported((moved, returned), both);
        assert_eq!(
            f.silent_counts(returned),
            (0, vec![(NotJudged::SensorDataMissing, 50)])
        );
        f.give_a_to(CUSTOMER, returned);
        f.assert_none_reported((returned, returned + 3 * DAY), both);
        // Until a device is heard again.
        let again = returned + 3 * DAY;
        f.hear(A, &site, &addr_of(1), again);
        f.assert_none_reported((again, again + 23 * HOUR), both);
        both(again + DAY);
        assert_eq!(
            f.silent_counts(again + DAY),
            (1, vec![(NotJudged::SensorDataMissing, 49)])
        );
        assert_eq!(f.silence(devices[0]), Some((again + DAY, again)));
    }
}

#[test]
fn a_sensor_or_channel_that_left_the_site_reports_no_device() {
    #[derive(Clone, Copy, Debug)]
    enum Leaving {
        Sensor,
        ToDefault,
        NewChannel,
        ListedChannel,
        ListedChannelRemoved,
    }
    let left = ago(20 * 24);
    for leaving in [
        Leaving::Sensor,
        Leaving::ToDefault,
        Leaving::NewChannel,
        Leaving::ListedChannel,
        Leaving::ListedChannelRemoved,
    ] {
        for heard_by_other in [false, true] {
            let f = watching();
            let is_of_channel = matches!(
                leaving,
                Leaving::ListedChannel | Leaving::ListedChannelRemoved
            );
            let start = ago(59 * 24);
            let site = if is_of_channel {
                f.site_of("Branch", &[B], &[channel("p1")], start)
            } else {
                f.site_of("Branch", &[A, B], &[], start)
            };
            let elsewhere = f.site_of("Elsewhere", &[], &[], start);
            f.fifty(&site);
            f.hear_fifty(A, &site, left - MINUTE);
            let sensors = [A.to_string()];
            let channels = [channel("p1")];
            let (token, update) = match leaving {
                Leaving::Sensor => (
                    &elsewhere,
                    DaiSiteUpdate {
                        sensors: Some(&sensors),
                        ..DaiSiteUpdate::default()
                    },
                ),
                Leaving::ToDefault => (
                    &site,
                    DaiSiteUpdate {
                        sensors: Some(&[]),
                        ..DaiSiteUpdate::default()
                    },
                ),
                Leaving::NewChannel | Leaving::ListedChannel => (
                    &elsewhere,
                    DaiSiteUpdate {
                        channels: Some(&channels),
                        ..DaiSiteUpdate::default()
                    },
                ),
                Leaving::ListedChannelRemoved => (
                    &site,
                    DaiSiteUpdate {
                        channels: Some(&[]),
                        ..DaiSiteUpdate::default()
                    },
                ),
            };
            f.dai()
                .update_site(CUSTOMER, token, &update, &left)
                .unwrap();
            let watch = |now| {
                f.watch(A, now);
                f.watch(B, now);
            };
            let mut from = left;
            if heard_by_other {
                from = left + 30 * HOUR;
                f.hear_fifty(B, &site, from);
            }
            f.assert_none_reported((from, from + 25 * HOUR), watch);
            let counts = f.silent_counts(from + 25 * HOUR);
            let missing = vec![(NotJudged::SensorDataMissing, 50)];
            assert_eq!(counts, (0, missing), "{leaving:?} {heard_by_other}");
        }
    }
}

#[test]
fn a_change_that_takes_nothing_out_of_the_site_makes_no_difference() {
    let f = watching();
    let start = ago(59 * 24);
    let site = f.site_of("Branch", &[A], &[], start);
    // A channel that left before the device was heard, and one that comes back later.
    let elsewhere = f.site_of("Elsewhere", &[], &[channel("p1"), channel("p2")], start);
    let device = f.add_critical([1])[0];
    f.bind_on(device, &site, ADDR, ago(50 * 24), None);
    f.hear(A, &site, ADDR, ago(40));
    let update = |channels: &[ChannelMember], time: i64| {
        let update = DaiSiteUpdate {
            channels: Some(channels),
            ..DaiSiteUpdate::default()
        };
        f.dai()
            .update_site(CUSTOMER, &elsewhere, &update, &time)
            .unwrap();
    };
    update(&[channel("p1")], ago(30));
    f.watch(A, NOW);
    assert_eq!(f.first_verdict(SILENT, NOW), "match");
    // A channel leaves at the next slot boundary, not before.
    update(&[channel("p1"), channel("p2")], NOW);
    assert_eq!(f.first_verdict(SILENT, NOW + SLOT - 1), "match");
    assert_eq!(f.first_verdict(SILENT, NOW + SLOT), "sensor_data_missing");
}

#[test]
fn one_of_two_sensors_that_stops_for_good_reports_no_device() {
    let f = watching();
    let site = f.first_site();
    f.fifty(&site);
    let stop = ago(20 * 24);
    f.watch(B, stop);
    f.hear_fifty(A, &site, stop);
    f.hear_fifty(B, &site, stop);
    let last = stop + 30 * HOUR;
    f.hear_fifty(A, &site, last);
    f.assert_none_reported((last, last + 25 * HOUR), |now| f.watch(A, now));
    assert_eq!(
        f.silent_counts(last + 25 * HOUR),
        (0, vec![(NotJudged::SensorDataMissing, 50)])
    );
    // With both watching, they are.
    f.watch(B, last + 25 * HOUR);
    assert_eq!(f.silent_counts(last + 25 * HOUR), (50, vec![]));
}

#[test]
fn a_sensor_that_heard_the_device_long_before_is_left_out() {
    let f = watching();
    f.one();
    let site = f.first_site();
    f.watch(A, NOW);
    f.hear(A, &site, ADDR, ago(25));
    let limit = ago(25) - 30 * DAY;
    f.watch(B, limit);
    for (time, verdict) in [
        (limit, "sensor_data_missing"),
        (limit - 1, "match"),
        (limit + 1, "sensor_data_missing"),
    ] {
        f.hear(B, &site, ADDR, time);
        assert_eq!(f.first_verdict(SILENT, NOW), verdict);
    }
}

#[test]
fn slots_with_observations_left_out_delay_a_match_by_their_length() {
    let f = watching();
    let device = f.one();
    let last = ago(48);
    f.hear(A, &f.first_site(), ADDR, last);
    let cut = |kind, from: i64, left_out, left_out_one_device| {
        for n in 0..12 {
            let slot = from + n * SLOT;
            let row = CutSlotRow {
                left_out,
                left_out_one_device,
                counted_from: slot,
            };
            f.put(DAI_CUT_SLOTS, &cut_slot_key(CUSTOMER, A, kind, slot), &row);
        }
    };
    let verdict_after = |hours: i64| {
        let now = last + hours * HOUR;
        f.watch(A, now);
        f.first_verdict(SILENT, now)
    };
    // Those of one device alone, and those of other kinds, delay nothing.
    cut(Kind::IpActivity, last + 2 * HOUR, 0, 9);
    cut(Kind::DnsName, last + 3 * HOUR, 9, 0);
    cut(Kind::ArpPair, last + 4 * HOUR, 9, 0);
    assert_eq!(verdict_after(24), "match");
    // The same hour of both kinds counts once.
    for (kind, hours) in [(Kind::IpActivity, 25), (Kind::Service, 25)] {
        cut(kind, last + 5 * HOUR, 1, 0);
        assert_eq!(verdict_after(hours - 1), "sensor_data_missing");
        assert_eq!(verdict_after(hours), "match");
        assert_eq!(f.silence(device), Some((last + hours * HOUR, last)));
    }
    cut(Kind::Service, last + 7 * HOUR, 1, 0);
    assert_eq!(verdict_after(25), "sensor_data_missing");
    assert_eq!(verdict_after(26), "match");
}

#[test]
fn a_backlog_reports_no_device_also_after_device_identification_was_off() {
    let f = watching();
    f.one();
    let read = ago(3 * 24);
    let last = read - HOUR;
    f.hear(A, &f.first_site(), ADDR, last);
    // The sensor sends all the time, and the agent is three days behind.
    f.watch(A, NOW);
    f.read_up_to(A, read);
    assert_eq!(f.verdict(SILENT, NOW), "sensor_data_missing");
    // One kind that is behind is enough.
    let behind = |kind| {
        f.watch(A, NOW);
        let dai = f.dai();
        dai.write(|txn| {
            let mut row = dai.cursor_in(txn, A, kind)?.unwrap();
            row.cursor = read;
            dai.put_cursor(txn, A, kind, &row)
        })
        .unwrap();
        f.first_verdict(SILENT, NOW)
    };
    for kind in SENT_KINDS {
        assert_eq!(behind(kind), "sensor_data_missing", "{kind:?}");
    }
    f.read_up_to(A, read);
    switch(&f.store, false, NOW);
    switch(&f.store, true, NOW + 5 * MINUTE);
    let on = NOW + 5 * MINUTE;
    // An hour was read, and nothing of the three days ever is.
    for (hours, verdict) in [
        (1, "sensor_data_missing"),
        (22, "sensor_data_missing"),
        (23, "match"),
    ] {
        let now = on + hours * HOUR;
        f.watch(A, now);
        assert_eq!(f.first_verdict(SILENT, now), verdict, "{hours} hours");
    }
}

// ---- Matches that stay and end ----

#[test]
fn a_match_stays_while_the_device_cannot_be_judged() {
    let f = watching();
    let device = f.one();
    let site = f.first_site();
    f.hear(A, &site, ADDR, ago(25));
    f.watch(A, NOW);
    f.evaluate_checks(NOW);
    let silence = Some((NOW, ago(25)));
    assert_eq!(f.silence(device), silence);
    assert_eq!(f.silences_reported(), [device]);

    // The sensor is lost, and the endpoint sent a report long after it.
    f.give_a_to(OTHER, NOW + HOUR);
    assert_eq!(f.silent_counts(NOW + 2 * HOUR), (1, vec![]));
    f.alter(device, |row| {
        row.identifiers.push(Identifier::endpoint(uuid(ENDPOINT)));
    });
    f.status_report(ENDPOINT, NOW + 3 * HOUR);
    assert_eq!(f.silent_counts(NOW + 28 * HOUR), (1, vec![]));
    // Nothing is left of what was heard.
    let dai = f.dai();
    dai.delete_prefix(&dai.ip_sent, &[]).unwrap();
    assert_eq!(f.silent_counts(NOW + 29 * HOUR), (1, vec![]));
    assert_eq!(f.silence(device), silence);
    assert_eq!(f.silences_reported().len(), 1);

    // One heard since does not stay, also if it can't be judged.
    let heard = NOW + 30 * HOUR;
    f.hear(A, &site, ADDR, heard);
    assert_eq!(
        f.silent_counts(heard + DAY),
        (0, vec![(NotJudged::SensorDataMissing, 1)])
    );
    // And a device that has no match gets none.
    assert_eq!(f.verdict(SILENT, heard + 2 * DAY), "sensor_data_missing");
    assert_eq!(f.silences_reported().len(), 1);
}

#[test]
fn a_match_ends_when_the_device_is_heard_and_begins_anew() {
    let f = watching();
    let device = f.one();
    let site = f.first_site();
    f.hear(A, &site, ADDR, ago(48));
    f.watch(A, NOW);
    f.evaluate_checks(NOW);
    assert_eq!(f.silence(device), Some((NOW, ago(48))));
    // A backlog brings a later time, at which it had long fallen silent.
    f.hear(A, &site, ADDR, ago(30));
    f.evaluate_checks(NOW + 1);
    assert_eq!(f.silence(device), Some((NOW, ago(30))));
    assert_eq!(f.silences_reported().len(), 1);
    let read = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    assert!(read.checks.contains(&SILENT));

    f.hear(A, &site, ADDR, NOW + HOUR);
    let now = NOW + 2 * HOUR;
    f.watch(A, now);
    assert_eq!(f.verdict(SILENT, now), "none");
    assert_eq!(f.silences_reported().len(), 1);
    let now = NOW + 25 * HOUR;
    f.watch(A, now);
    assert_eq!(f.verdict(SILENT, now), "match");
    assert_eq!(f.silence(device), Some((now, NOW + HOUR)));
    assert_eq!(f.silences_reported(), [device, device]);
}

/// Returns two critical devices of `f` that fell silent one after the other and matched
/// so, 25 and 24 hours ago, each last heard 24 hours before.
///
/// Their addresses are fixed: a merge decides bindings anew from the evidence, and keeps
/// fixed addresses.
fn two_silent(f: &Fixture) -> Vec<Uuid> {
    let site = f.first_site();
    let devices = f.add_critical([1, 2]);
    for (n, device) in (1..).zip(&devices) {
        let address = (site.clone(), ip(&addr_of(n)));
        let key = address_key(CUSTOMER, &address.0, address.1);
        f.put(DAI_FIXED_IPS, &key, device);
        f.alter(*device, |row| {
            row.fixed_ips.insert(address);
        });
        f.hear(A, &site, &addr_of(n), ago(50 - i64::from(n)));
    }
    for now in [ago(25), ago(24)] {
        f.watch(A, now);
        f.evaluate_checks(now);
    }
    assert_eq!(f.silence(devices[0]), Some((ago(25), ago(49))));
    assert_eq!(f.silence(devices[1]), Some((ago(24), ago(48))));
    devices
}

#[test]
fn a_merged_match_has_the_earliest_first_time_and_the_latest_last_heard() {
    // The survivor matched first, or the absorbed one did; and the sensor still watches,
    // or it is lost, so that the device can't be judged.
    for (survivor, is_lost) in [(0, false), (1, false), (0, true), (1, true)] {
        let f = watching();
        let devices = two_silent(&f);
        if is_lost {
            f.give_a_to(OTHER, ago(23));
        } else {
            f.watch(A, NOW);
        }
        f.store
            .merge_dai_devices(
                CUSTOMER,
                devices[survivor],
                &[devices[1 - survivor]],
                &DaiDeviceContextEdit::default(),
            )
            .unwrap();
        assert_eq!(f.matching(SILENT), [devices[survivor]]);
        let silence = Some((ago(25), ago(48)));
        assert_eq!(f.silence(devices[survivor]), silence);
        // It was heard at the addresses of both, and not since it matched.
        assert_eq!(f.silent_counts(NOW), (1, vec![]), "{survivor} {is_lost}");
        assert_eq!(f.silence(devices[survivor]), silence);
        assert_eq!(f.silences_reported().len(), 2);
    }
}

#[test]
fn a_device_changed_during_an_evaluation_is_judged_by_what_is_stored_then() {
    for (heard, matches) in [(ago(1), false), (ago(30), true)] {
        let f = watching();
        let device = f.one();
        let site = f.first_site();
        f.hear(A, &site, ADDR, ago(48));
        f.watch(A, NOW);
        let store = Rc::clone(&f.store);
        let key = ip_sent_key(CUSTOMER, &site, ip(ADDR), A);
        set_check_hook(
            CheckPoint::Marked,
            Box::new(move |_| {
                let dai = store.dai();
                dai.write(|txn| Dai::put_row(txn, &dai.ip_sent, &key, &heard))?;
                let version = store.dai_device(CUSTOMER, device, NOW)?.unwrap().version;
                let edit = DaiDeviceContextEdit {
                    owner: DaiValueChange::Set("somebody".to_string()),
                    ..DaiDeviceContextEdit::default()
                };
                store.set_dai_device_context(CUSTOMER, device, version, &edit)?;
                Ok(())
            }),
        );
        f.evaluate_checks(NOW);
        assert_eq!(f.silence(device), matches.then_some((NOW, heard)));
    }
}
