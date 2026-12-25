//! Tests of the DHCP server flag of a device: the time it rests on, its end
//! with the customer's history, and the role that comes and goes with it.

use std::collections::BTreeSet;

use super::super::super::device_retention::set_dhcp_server_cleared_hook;
use super::*;
use crate::{DaiDeviceRole, DaiOperatorClassification};

const PERIOD: i64 = 180 * DAY;
const OTHER_ADDR: &str = "10.0.0.2";
const FLAG: &str = "was_dhcp_server";
const TYPE: &str = "classification.device_type";
const ROLES: &str = "classification.roles";
const SERVER_TYPE: &str = r#"{"value":"server","grade":"medium","origin":"pack"}"#;
const DHCP_ROLE: &str = r#"[{"value":"dhcp_server","grade":"high","origin":"pack"}]"#;

fn dhcp_server(addr: &str) -> Body {
    Body::DhcpServer {
        server_ip: ip(addr),
        server_id: None,
    }
}

fn set_of(role: DaiDeviceRole) -> BTreeSet<DaiDeviceRole> {
    BTreeSet::from([role])
}

/// Returns the change of `path` from `before` to `after`.
fn change(path: &str, before: &str, after: &str) -> (String, String, String) {
    (path.to_string(), before.to_string(), after.to_string())
}

/// Returns the changes of a device that gets the flag, the role and the type
/// the role gives.
fn gained() -> [(String, String, String); 3] {
    [
        change(FLAG, "false", "true"),
        change(TYPE, "null", SERVER_TYPE),
        change(ROLES, "null", DHCP_ROLE),
    ]
}

/// Returns the changes of a device that loses what [`gained`] gives.
fn lost() -> [(String, String, String); 3] {
    gained().map(|(path, before, after)| (path, after, before))
}

impl Fixture {
    /// Creates the device of [`acme`]`(1)` at [`ADDR`], seen until day 100, so
    /// that it is still active when the history of its first day ends.
    fn lasting_device(&self) -> Uuid {
        observe(&self.store, &ack(m(0), acme(1)), m(0), 10);
        let device = self.holder(acme(1));
        let later = m(0) + 100 * DAY;
        observe(&self.store, &ack(later, acme(1)), later, 10);
        device
    }

    /// Applies that a DHCP server was seen at [`ADDR`] at `time`.
    fn serves(&self, time: i64, now: i64) {
        observe(&self.store, &dhcp_server(ADDR), time, now);
    }

    fn served(&self, device: Uuid) -> Option<i64> {
        self.device(device).dhcp_server_seen
    }

    /// Returns the flag as the detail of `device` gives it.
    fn flag(&self, device: Uuid) -> bool {
        self.store
            .dai_device(CUSTOMER, device, NOW)
            .unwrap()
            .unwrap()
            .was_dhcp_server
    }

    /// Returns the paths of each change entry of source expiry of `device`.
    fn expiries(&self, device: Uuid) -> Vec<Vec<String>> {
        self.changes(device)
            .into_iter()
            .filter(|(_, entry)| entry.source == ChangeSource::Expiry)
            .map(|(_, entry)| entry.fields.into_iter().map(|field| field.path).collect())
            .collect()
    }

    fn roles_of(&self, device: Uuid) -> Vec<DaiDeviceRole> {
        let stored = self.stored(device).unwrap();
        stored.roles.iter().map(|entry| entry.role).collect()
    }
}

#[test]
fn the_flag_and_its_role_end_with_the_history_and_come_back() {
    let f = classified();
    let device = f.lasting_device();
    let version = f.device(device).version;
    f.serves(m(1), 11);
    assert_eq!(f.device(device).version, version + 1);
    assert!(f.flag(device));
    assert_eq!(f.roles_of(device), [DaiDeviceRole::DhcpServer]);
    assert_eq!(f.latest_values(device), gained());
    let before = f.device(device);

    // Exactly at the start of the history it stays.
    f.retention(m(1) + PERIOD);
    assert_eq!(f.device(device), before);
    assert_eq!(f.computed_at(device), 11);

    let now = m(1) + PERIOD + 1;
    f.retention(now);
    assert!(!f.flag(device));
    assert_eq!(f.roles_of(device), []);
    assert_eq!(f.values(device), "- - - - Acme:low");
    assert_eq!(f.computed_at(device), now);
    assert_eq!(f.latest_values(device), lost());
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!(
        (entry.kind, entry.source, entry.time),
        (ChangeKind::Changed, ChangeSource::Expiry, now)
    );
    assert_eq!(f.expiries(device), [[FLAG, TYPE, ROLES]]);
    let ended = DeviceRow {
        dhcp_server_seen: None,
        version: before.version + 1,
        ..before
    };
    assert_eq!(f.device(device), ended);
    f.assert_current(device);

    // Another run finds nothing.
    f.retention(now + 1);
    assert_eq!(f.device(device), ended);
    assert_eq!(f.computed_at(device), now);

    let again = m(0) + 185 * DAY;
    f.serves(again, 12);
    assert!(f.flag(device));
    assert_eq!(f.served(device), Some(again));
    assert_eq!(f.latest_values(device), gained());
    assert_eq!(f.device(device).version, ended.version + 1);
    assert_eq!(f.computed_at(device), 12);
    f.assert_current(device);
}

#[test]
fn a_later_observation_only_moves_the_time_forward() {
    let f = classified();
    let device = f.lasting_device();
    // The last seen time of the observation counts, not the first.
    enqueue_in(&f.store.dai(), A, m(0), &dhcp_server(ADDR), m(1), m(3));
    f.store.apply_dai_slot(A, m(0), 10, 11).unwrap();
    assert_eq!(f.served(device), Some(m(3)));
    let version = f.device(device).version;
    let changes = f.changes(device).len();

    let later = m(0) + 50 * DAY;
    // A later one, the same again, and an earlier one that arrives late.
    for time in [later, later, m(10)] {
        f.serves(time, 99);
        assert_eq!(f.served(device), Some(later));
        assert_eq!(f.device(device).version, version);
        assert_eq!(f.changes(device).len(), changes);
        assert_eq!(f.computed_at(device), 11);
    }

    // The time it moved to is what retention goes by.
    f.retention(later + PERIOD);
    assert!(f.flag(device));
    f.retention(later + PERIOD + 1);
    assert!(!f.flag(device));
}

#[test]
fn the_other_inputs_and_their_roles_stay_when_only_the_flag_ends() {
    let f = classified();
    let device = f.lasting_device();
    f.serves(m(1), 11);
    let recent = m(0) + 100 * DAY;
    observe(&f.store, &service(53), recent, 12);
    observe(&f.store, &software(ADDR, UBUNTU), recent, 12);
    assert_eq!(
        f.roles_of(device),
        [DaiDeviceRole::DnsServer, DaiDeviceRole::DhcpServer]
    );
    let inputs = || {
        [
            super::super::super::super::DAI_SERVICES,
            super::super::super::super::DAI_SOFTWARE_STRINGS,
        ]
        .map(|family| f.rows(family))
    };
    let before = (inputs(), f.device(device));
    f.retention(m(1) + PERIOD + 1);
    assert_eq!(f.roles_of(device), [DaiDeviceRole::DnsServer]);
    // The other role still gives the type.
    assert_eq!(
        f.values(device),
        "server:medium linux:high Ubuntu:high - Acme:low"
    );
    assert_eq!(f.latest_change(device).1, [FLAG, ROLES]);
    assert_eq!(inputs(), before.0);
    assert_eq!(
        f.device(device),
        DeviceRow {
            dhcp_server_seen: None,
            version: before.1.version + 1,
            ..before.1
        }
    );
    f.assert_current(device);
}

#[test]
fn an_observation_racing_retention_is_not_lost() {
    for retention_first in [false, true] {
        let f = classified();
        let device = f.lasting_device();
        f.serves(m(1), 11);
        let version = f.device(device).version;
        let now = m(1) + PERIOD + 1;
        let recent = m(0) + 179 * DAY;
        let store = Rc::clone(&f.store);
        if retention_first {
            set_before_apply_commit_hook(Box::new(move |_| {
                store.dai().apply_whole_retention(now).unwrap();
            }));
            f.serves(recent, 12);
        } else {
            set_dhcp_server_cleared_hook(Box::new(move |_| {
                observe(&store, &dhcp_server(ADDR), recent, 12);
            }));
            f.retention(now);
        }
        assert!(f.flag(device));
        assert_eq!(f.served(device), Some(recent));
        assert_eq!(f.roles_of(device), [DaiDeviceRole::DhcpServer]);
        // Retention that committed first ended the flag, and the observation
        // set it again; otherwise the flag never ended.
        let added = if retention_first { 2 } else { 0 };
        assert_eq!(f.device(device).version, version + added);
        assert_eq!(f.expiries(device).len(), usize::from(retention_first));
        f.assert_current(device);
    }
}

#[test]
fn a_role_that_needs_the_flag_unset_appears_when_it_ends_but_not_in_the_feed() {
    let f = setup();
    apply_pack(&f.store, "20261218.1", |pack| {
        pack.roles = serde_json::from_value(serde_json::json!([
            {"id": "no-dhcp", "role": "printer", "grade": "high", "dhcp_server": false}
        ]))
        .unwrap();
    });
    enable_at(&f, NOON - 30 * DAY);
    let device = f.lasting_device();
    assert_eq!(f.roles_of(device), [DaiDeviceRole::Printer]);
    f.serves(m(1), 11);
    assert_eq!(f.roles_of(device), []);
    f.clear_feed();
    f.retention(m(1) + PERIOD + 1);
    assert_eq!(f.roles_of(device), [DaiDeviceRole::Printer]);
    assert_eq!(f.latest_change(device).0, ChangeSource::Expiry);
    assert_eq!(f.latest_change(device).1, [FLAG, TYPE, ROLES]);
    assert_eq!(f.written(), []);
}

#[test]
fn the_feed_has_the_role_when_it_comes_back_and_not_when_it_ends() {
    let f = classified();
    enable_at(&f, NOON - 30 * DAY);
    let device = f.lasting_device();
    let added = [FeedChange::RolesChanged {
        device,
        added: set_of(DaiDeviceRole::DhcpServer),
        removed: BTreeSet::new(),
    }];
    f.clear_feed();
    let first = m(0) + 8 * DAY;
    f.serves(first, NOON);
    assert_eq!(f.written(), added);
    f.clear_feed();
    f.retention(first + PERIOD + 1);
    assert!(!f.flag(device));
    assert_eq!(f.written(), []);
    f.serves(first + PERIOD + HOUR, NOON);
    assert_eq!(f.written(), added);
}

#[test]
fn a_merge_keeps_the_latest_time_and_a_split_leaves_it_with_the_original() {
    let (early, late) = (Some(m(1)), Some(m(2)));
    // The survivor's, the merged device's and the result.
    for (survivors, others, expected) in [
        (early, None, early),
        (None, early, early),
        (early, late, late),
        (late, early, late),
        (None, None, None),
    ] {
        let f = classified();
        observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
        observe(&f.store, &ack_at(m(0), OTHER_ADDR, acme(2)), m(0), 10);
        for (addr, time) in [(ADDR, survivors), (OTHER_ADDR, others)] {
            if let Some(time) = time {
                observe(&f.store, &dhcp_server(addr), time, 11);
            }
        }
        let (survivor, other) = (f.holder(acme(1)), f.holder(acme(2)));
        let choices = crate::DaiDeviceContextEdit::default();
        f.dai()
            .merge_devices(CUSTOMER, survivor, &[other], &choices, &NOW)
            .unwrap();
        assert_eq!(f.served(survivor), expected);
        assert_eq!(f.flag(survivor), expected.is_some());
        // Only a survivor that had none and gets one changed its flag.
        let (_, entry) = f.changes(survivor).pop().unwrap();
        assert_eq!(entry.kind, ChangeKind::Merged);
        assert_eq!(
            entry.fields.iter().any(|field| field.path == FLAG),
            survivors.is_none() && others.is_some()
        );
        f.assert_current(survivor);

        let moved = DaiIdentifier::from(&id(acme(2)));
        let new = f
            .dai()
            .split_device(CUSTOMER, survivor, &[moved], &NOW)
            .unwrap();
        assert_eq!((f.served(survivor), f.served(new)), (expected, None));
        assert!(!f.flag(new));
        f.assert_current(new);
    }
}

#[test]
fn what_an_operator_set_of_the_role_stays() {
    let role = || set_of(DaiDeviceRole::DhcpServer);
    let none = DaiOperatorClassification::default;
    let taken_off = DaiOperatorClassification {
        remove_roles: role(),
        ..none()
    };
    let given = DaiOperatorClassification {
        add_roles: role(),
        ..none()
    };
    for (set, expected) in [
        (taken_off, vec![]),
        (given, vec![DaiDeviceRole::DhcpServer]),
    ] {
        let f = classified();
        let device = f.lasting_device();
        f.serves(m(1), 11);
        f.set(device, &set).unwrap();
        assert_eq!(f.roles_of(device), expected);
        // Neither the end of the flag nor its return changes more than it.
        f.retention(m(1) + PERIOD + 1);
        assert_eq!(f.roles_of(device), expected);
        assert_eq!(f.latest_values(device), [change(FLAG, "true", "false")]);
        f.serves(m(0) + 185 * DAY, 12);
        assert_eq!(f.roles_of(device), expected);
        assert_eq!(f.latest_values(device), [change(FLAG, "false", "true")]);
        assert_eq!(f.device(device).operator_classification, set);
    }
}

#[test]
fn each_step_of_one_run_writes_its_own_entry() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
    f.serves(m(1), 11);
    f.retention(m(1) + PERIOD + 1);
    assert_eq!(
        f.expiries(device),
        [
            vec!["activity"],
            vec!["classification.os_family", "classification.os_name"],
            vec![FLAG, TYPE, ROLES],
        ]
    );
    let row = f.device(device);
    assert_eq!(
        (row.activity, row.dhcp_server_seen),
        (Activity::NotSeen, None)
    );
}
