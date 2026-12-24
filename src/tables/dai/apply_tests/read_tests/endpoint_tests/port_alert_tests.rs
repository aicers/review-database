//! Tests of the detections of newly opened ports: which new services of the feed they
//! cover, also after the device or its endpoint changed, and their retention and
//! deletion.

use super::*;
use crate::{
    DaiFeedChange, DaiFeedOrder, DaiFeedRequest,
    event::fixture::{opened_port, port_key},
    tables::DAI_HOST_PORT_ALERTS,
};

const TCP: u8 = 6;
const UDP: u8 = 17;

/// Returns the detection that `port` of `protocol` was opened at `time`.
fn alert(protocol: &str, address: &str, port: i64, time: i64) -> PortAlert {
    PortAlert::of(&opened_port(time, port_key(protocol, address, port))).unwrap()
}

fn add_in(dai: &Dai<'_>, customer: u32, n: u128, alert: &PortAlert) {
    dai.write(|txn| dai.add_port_alert(txn, (customer, id(n)), alert))
        .unwrap();
}

impl World {
    /// Stores that `port` of `protocol` was opened on endpoint `n` at `time`.
    fn opened(&self, n: u128, protocol: &str, port: i64, time: i64) {
        let alert = alert(protocol, "0.0.0.0", port, time);
        add_in(&self.dai(), CUSTOMER, n, &alert);
    }

    /// Reports the new service `port` of `protocol` on `device`, observed at `time`.
    fn served(&self, device: Uuid, protocol: u8, port: u16, time: i64) {
        let dai = self.dai();
        let change = FeedChange::ServiceNew {
            device,
            port,
            protocol,
        };
        dai.write(|txn| dai.append_changes(txn, CUSTOMER, time, time, vec![change.clone()]))
            .unwrap();
    }

    /// Returns, for each new service in the feed read at `now`, its device and whether
    /// it is covered, in order.
    fn covered_at(&self, now: i64) -> Vec<(Uuid, bool)> {
        let request = DaiFeedRequest {
            order: DaiFeedOrder::OldestFirst,
            from: None,
            limit: 500,
            kinds: None,
            recorded: None,
        };
        let page = self.store.dai_change_feed(CUSTOMER, &request, now).unwrap();
        page.changes
            .into_iter()
            .filter_map(|entry| match entry.change {
                DaiFeedChange::ServiceNew {
                    device,
                    covered_by_detection,
                    ..
                } => Some((device.device, covered_by_detection)),
                _ => None,
            })
            .collect()
    }

    fn covered(&self) -> Vec<bool> {
        self.covered_at(NOW).into_iter().map(|(_, is)| is).collect()
    }
}

/// Turns device identification of [`OTHER`] on, with the default history period.
fn enable_other(w: &World) {
    let stored = w.dai().settings(OTHER).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: true,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms,
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    w.dai()
        .set_settings(OTHER, stored.revision, &update, &NOON)
        .unwrap();
}

/// Returns a fixture whose endpoint 1 is on the device of MAC 1.
fn linked() -> (World, Uuid) {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    (w, device)
}

#[test]
fn a_detection_within_24_hours_of_the_same_port_covers_a_service() {
    let time = m(0) + 10 * DAY;
    for (offset, expected) in [
        (-DAY - 1, false),
        (-DAY, true),
        (0, true),
        (DAY, true),
        (DAY + 1, false),
    ] {
        for (name, protocol) in [("tcp", TCP), ("udp", UDP)] {
            let (w, device) = linked();
            w.served(device, protocol, 443, time);
            assert_eq!(w.covered(), [false]);
            w.opened(1, name, 443, time + offset);
            // The next change is of another port or protocol.
            w.served(device, protocol, 444, time);
            w.served(device, protocol, 442, time);
            w.served(device, TCP + UDP - protocol, 443, time);
            let covered = [expected, false, false, false];
            assert_eq!(w.covered(), covered, "{offset} {name}");
            // Also 8 days later.
            let later: Vec<bool> = w
                .covered_at(time + 8 * DAY)
                .into_iter()
                .map(|(_, is)| is)
                .collect();
            assert_eq!(later, covered);
        }
    }
}

#[test]
fn a_detection_covers_a_service_whatever_its_address() {
    for address in ["10.9.8.7", "::", "2001:db8::1"] {
        let (w, device) = linked();
        w.served(device, TCP, 22, m(5));
        add_in(&w.dai(), CUSTOMER, 1, &alert("tcp", address, 22, m(6)));
        assert_eq!(w.covered(), [true], "{address}");
        // One of the same time again adds no row.
        add_in(&w.dai(), CUSTOMER, 1, &alert("tcp", "::1", 22, m(6)));
        assert_eq!(w.count(DAI_HOST_PORT_ALERTS), 1);
    }
}

#[test]
fn a_detection_of_another_device_or_customer_covers_nothing() {
    let (mut w, device) = linked();
    let other = w.device_of_mac(2);
    w.on_device(2, hw(2, Some(2)), other);
    w.served(device, TCP, 22, m(5));
    w.opened(2, "tcp", 22, m(5));
    // An endpoint without a device, and one of another customer.
    w.opened(3, "tcp", 22, m(5));
    enable_other(&w);
    add_in(&w.dai(), OTHER, 1, &alert("tcp", "::", 22, m(5)));
    assert_eq!(w.covered(), [false]);
    // Endpoint 3 comes to the device after the change.
    w.put_on(3, device, m(30));
    assert_eq!(w.covered(), [true]);
}

#[test]
fn a_merged_device_keeps_its_covered_services() {
    let (w, device) = linked();
    let survivor = w.device_of_mac(2);
    w.served(device, TCP, 22, m(5));
    w.served(survivor, TCP, 23, m(5));
    w.opened(1, "tcp", 22, m(6));
    w.opened(1, "tcp", 23, m(6));
    assert_eq!(w.covered(), [true, false]);
    merge_in(&w.dai(), survivor, &[device]).unwrap();
    assert_eq!(w.covered_at(NOW), [(survivor, true), (survivor, true)]);
}

#[test]
fn a_split_takes_the_detections_along() {
    let (mut w, device) = linked();
    w.on_device(2, hw(2, Some(2)), device);
    w.served(device, TCP, 22, m(5));
    w.opened(2, "tcp", 22, m(6));
    assert_eq!(w.covered(), [true]);
    let new = split_in(&w.dai(), device, &[endpoint_id(2)]).unwrap();
    // The change stays with the device, of which the endpoint never was.
    assert_eq!(w.covered_at(NOW), [(device, false)]);
    w.served(new, TCP, 22, m(7));
    assert_eq!(w.covered_at(NOW), [(device, false), (new, true)]);
}

#[test]
fn a_detached_endpoint_leaves_what_it_covered_before() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    w.reported(2, same.clone(), m(2));
    assert_eq!(w.device_of(2), Some(device));
    w.served(device, TCP, 22, m(3));
    w.opened(2, "tcp", 22, m(3));
    w.take_turns(&[2, 1, 2, 1], &same, 5);
    let new = w.device_of(2).unwrap();
    assert_ne!(new, device);
    // One of after the detachment, on either device.
    w.served(device, TCP, 22, m(60));
    w.served(new, TCP, 22, m(60));
    assert_eq!(
        w.covered_at(NOW),
        [(device, true), (device, false), (new, true)]
    );
    // The device it left was merged into another since.
    let survivor = w.device_of_mac(3);
    merge_in(&w.dai(), survivor, &[device]).unwrap();
    assert_eq!(
        w.covered_at(NOW),
        [(survivor, true), (survivor, false), (new, true)]
    );
}

#[test]
fn a_service_of_a_device_without_an_endpoint_is_not_covered() {
    let w = world();
    let device = w.device_of_mac(1);
    w.served(device, TCP, 22, m(5));
    w.opened(1, "tcp", 22, m(5));
    assert_eq!(w.covered(), [false]);
}

#[test]
fn a_port_is_recorded_only_while_device_identification_is_on() {
    let w = world();
    let mut rows = 0;
    for on in [true, false, true] {
        w.update_settings(|update| update.device_account_identification = on);
        w.opened(1, "tcp", 22, m(rows));
        rows += i64::from(on);
        let count = i64::try_from(w.count(DAI_HOST_PORT_ALERTS)).unwrap();
        assert_eq!(count, rows, "{on}");
    }
    // Nor for a customer without settings.
    add_in(&w.dai(), 77, 1, &alert("tcp", "::", 22, m(5)));
    assert_eq!(w.rows_of(DAI_HOST_PORT_ALERTS, 77), []);
}

#[test]
fn retention_deletes_the_ports_older_than_the_history_of_their_customer() {
    let w = world();
    w.update_settings(|update| update.history_retention_days = Some(90));
    enable_other(&w);
    let now = NOON + 400 * DAY;
    for customer in [CUSTOMER, OTHER] {
        for age in [90, 180] {
            for late in [0, 1] {
                let time = now - age * DAY - late;
                add_in(&w.dai(), customer, 1, &alert("tcp", "::", 22, time));
            }
        }
    }
    assert_eq!(w.count(DAI_HOST_PORT_ALERTS), 8);
    w.retention(now);
    // 90 days, and 180.
    let left = [CUSTOMER, OTHER].map(|customer| w.rows_of(DAI_HOST_PORT_ALERTS, customer).len());
    assert_eq!(left, [1, 3]);
}

#[test]
fn a_deletion_of_the_customer_deletes_its_ports_also_one_added_meanwhile() {
    let w = world();
    enable_other(&w);
    for customer in [CUSTOMER, OTHER] {
        add_in(&w.dai(), customer, 1, &alert("tcp", "::", 22, m(1)));
    }
    let theirs = w.rows_of(DAI_HOST_PORT_ALERTS, OTHER);
    // While the settings are deleted, and then never again.
    set_before_commit_hook(Box::new(|db| {
        add_in(&open_dai(db), CUSTOMER, 1, &alert("tcp", "::", 22, m(2)));
    }));
    w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    add_in(&w.dai(), CUSTOMER, 1, &alert("tcp", "::", 22, m(3)));
    assert_eq!(theirs.len(), 1);
    assert_eq!(w.rows(DAI_HOST_PORT_ALERTS), theirs);
}

#[test]
fn a_port_added_while_the_customer_is_deleted_is_not_left() {
    let w = world();
    let dai = w.dai();
    let port = alert("tcp", "::", 22, m(1));
    let mut attempts = 0;
    // The whole deletion runs before the port commits.
    dai.write(|txn| {
        dai.add_port_alert(txn, (CUSTOMER, id(1)), &port)?;
        attempts += 1;
        if attempts == 1 {
            w.store.delete_dai_customer(CUSTOMER, &[])?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(w.rows_of(DAI_HOST_PORT_ALERTS, CUSTOMER), []);
}
