//! Tests of the history period of each customer: which rows of which tables
//! follow it, when a change of it takes effect, and that the rows referring
//! to each other stay consistent under any period.

use super::super::account::{
    AccountEvidenceSource, AccountKind, AccountRow, AccountScope, KindSource, LogonKey,
    LogonProtocol, LogonRow, account_evidence_key, account_key, decode_account_evidence_key,
    decode_account_key, decode_logon_key, logon_key,
};
use super::super::account_device::{
    AccountDeviceRow, account_device_key, decode_account_device_key,
};
use super::super::apply::arp::{ArpCandidate, ArpMacRow, arp_mac_key};
use super::super::change_feed::{FeedRow, feed_key};
use super::super::coverage::daily_key;
use super::super::cursor::CursorRow;
use super::super::cut_slot::{CutSlotRow, cut_slot_key};
use super::super::device::{
    EarlierOwner, Origin, alias_key, change_key, fixed_ip_end_key, software_key,
};
use super::super::ip_sent::ip_sent_key;
use super::super::netbios::{AccountAliasRow, LearnedRealm, RealmsRow, account_alias_key};
use super::super::observation::{
    ActivityRow, GapRow, ObservationRow, counter_key, gap_key, observation_key, part_key,
    summary_key,
};
use super::super::observed::{AttributeRow, ObservedRow, attribute_key, fingerprint_prefix};
use super::super::radius::{RadiusAccountRow, RadiusSession, device_account_key};
use super::super::range::{block_key, day_key, subnet_key};
use super::super::retention::set_sensor_rows_scanned_hook;
use super::radius_tests::radius;
use super::*;
use crate::classification::DaiOperatorClassification;
use crate::tables::{self, serialize};

/// A customer with a period of 365 days.
const LONG: u32 = 3;
/// A customer without stored settings.
const UNSET: u32 = 4;
/// A customer with a period of 90 days and device identification off.
const OFF: u32 = 5;
/// The sensor of [`LONG`].
const E: &str = "piglet.e.example";
/// The name of a sensor no node gives.
const GONE: &str = "piglet.gone.example";
/// Each customer with its period in days.
const PERIODS: [(u32, i64); 5] = [
    (CUSTOMER, 90),
    (OTHER, 180),
    (LONG, 365),
    (UNSET, 180),
    (OFF, 90),
];

/// A row to store: its family, key and value.
type Stored = (&'static str, Vec<u8>, Vec<u8>);

/// Saves the history period of `customer`, keeping its other settings.
fn save_days(dai: &Dai<'_>, customer: u32, on: bool, days: u32) {
    let stored = dai.settings(customer).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: on,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms,
        coverage_alert_percent: None,
        history_retention_days: Some(days),
        host_kinds: None,
    };
    dai.set_settings(customer, stored.revision, &update, &(NOON - HOUR))
        .unwrap();
}

/// Returns [`setup`] with the periods of [`PERIODS`] and the sensor [`E`].
fn periods() -> Fixture {
    let f = setup();
    f.store
        .node_map()
        .put(&node("e", LONG, "e.example"))
        .unwrap();
    save_days(&f.dai(), CUSTOMER, true, 90);
    save_days(&f.dai(), OTHER, true, 180);
    save_days(&f.dai(), LONG, true, 365);
    save_days(&f.dai(), OFF, false, 90);
    f
}

/// Gives the node named `name` to `customer`.
fn move_node(db: &rocksdb::OptimisticTransactionDB, name: &str, customer: u32) {
    let nodes = db.cf_handle(tables::NODES).unwrap();
    for entry in db.iterator_cf(nodes, rocksdb::IteratorMode::Start) {
        let (key, value) = entry.unwrap();
        if key.is_empty() {
            continue;
        }
        let mut inner: tables::InnerNode = tables::deserialize(&value).unwrap();
        if inner.name == name {
            inner.profile.as_mut().unwrap().customer_id = customer;
            db.put_cf(nodes, key, serialize(&inner).unwrap()).unwrap();
            return;
        }
    }
    panic!("no node is named {name}");
}

impl Fixture {
    fn store_rows(&self, rows: &[Stored]) {
        let db = self.db();
        for (family, key, value) in rows {
            db.put_cf(db.cf_handle(family).unwrap(), key, value)
                .unwrap();
        }
    }

    fn has(&self, family: &str, key: &[u8]) -> bool {
        let db = self.db();
        db.get_cf(db.cf_handle(family).unwrap(), key)
            .unwrap()
            .is_some()
    }

    /// Returns whether the row of each of `rows` is stored.
    fn are_stored(&self, rows: &[Stored]) -> Vec<bool> {
        rows.iter()
            .map(|(family, key, _)| self.has(family, key))
            .collect()
    }
}

fn uuid(customer: u32, n: u8, part: u8) -> Uuid {
    Uuid::from_u128(u128::from(customer) << 16 | u128::from(n) << 8 | u128::from(part))
}

fn seen_row(n: u8, time: i64) -> SeenRow {
    SeenRow {
        customer_id: CUSTOMER,
        body: dns(&format!("host{n}"), "10.1.0.1"),
        first_seen: time,
        last_seen: time,
    }
}

/// Returns the row a summary of `sensor` last seen at `end` is.
fn summary_row(sensor: &str, n: u8, end: i64) -> Stored {
    let row = seen_row(n, end);
    (
        tables::DAI_OBSERVATION_SUMMARIES,
        summary_key(
            sensor,
            Kind::DnsName,
            &identifier_hash(&row.body).unwrap(),
            None,
        ),
        serialize(&row).unwrap(),
    )
}

/// Returns a row of `customer` of every customer-keyed table that follows the
/// history period and expires as a whole, whose time is `time`; a logon is
/// dated `date`. Rows of different `n` share no key and refer to no other.
#[allow(clippy::too_many_lines)] // One row per table.
fn customer_rows(customer: u32, n: u8, time: i64, date: i32) -> Vec<Stored> {
    let id = |part| uuid(customer, n, part);
    let addr = ip(&format!("10.1.0.{n}"));
    let body = dns(&format!("host{n}"), "10.1.0.1");
    let hash = identifier_hash(&body).unwrap();
    let observed = ObservedRow {
        body: body.clone(),
        first_seen: time,
        last_seen: time,
    };
    let product = RadiusAccountRow {
        end: Some(time),
        account: id(1),
        end_estimated: false,
        session: Vec::new(),
        last: time,
        inactivity: HOUR,
        device: Some(id(2)),
        mac: None,
        endpoint: None,
        nas_id: String::new(),
        nas_port: 1,
        nas_port_id: String::new(),
    };
    let logon = LogonKey {
        account: id(1),
        date,
        source: String::new(),
        target: String::new(),
        protocol: LogonProtocol::Ldap.number(),
    };
    let name = format!("ACCOUNT{n}");
    let mac = format!("02:00:00:00:01:{n:02x}");
    let mut fingerprint = fingerprint_prefix(customer, &mac);
    fingerprint.extend_from_slice(&hash);
    vec![
        // The gaps, the departures and the cut slots of a sensor, and what it heard, follow
        // the customer in their key, also if the sensor is another customer's.
        (
            tables::DAI_SENSOR_GAPS,
            gap_key(customer, E, Kind::DnsName, time - HOUR),
            serialize(&GapRow::everywhere(time)).unwrap(),
        ),
        (
            tables::DAI_SENSOR_DEPARTURES,
            KeyWriter::default().u32(customer).str(E).i64(time).finish(),
            serialize(&(time - DAY, time - HOUR)).unwrap(),
        ),
        (
            tables::DAI_CUT_SLOTS,
            cut_slot_key(customer, E, Kind::DnsName, time - 5 * MINUTE),
            serialize(&CutSlotRow {
                left_out: 1,
                left_out_one_device: 0,
                counted_from: time - 5 * MINUTE,
            })
            .unwrap(),
        ),
        (
            tables::DAI_IP_ACTIVITY,
            address_key(customer, "site", addr),
            serialize(&ActivityRow {
                first_seen: time,
                last_seen: time,
            })
            .unwrap(),
        ),
        (
            tables::DAI_IP_SENT,
            ip_sent_key(customer, "site", addr, E),
            serialize(&time).unwrap(),
        ),
        (
            tables::DAI_FIXED_IP_ENDS,
            fixed_ip_end_key(customer, "site", addr, id(2)),
            serialize(&time).unwrap(),
        ),
        (
            tables::DAI_BINDINGS,
            binding_key(customer, "bound", addr, time - HOUR),
            serialize(&BindingRow {
                end: Some(time),
                device: id(2),
                evidence_kind: 1,
                evidence_identifier: Identifier::mac(&mac),
                server_id: None,
                last_strong: time,
                inactivity: HOUR,
                end_estimated: false,
                exclusion_close: false,
                tentative: false,
                device_by_ndp: false,
                lease_end: None,
                dhcpv6_client: None,
                endpoint: None,
                shared_mac: false,
            })
            .unwrap(),
        ),
        (
            tables::DAI_DEVICE_BINDINGS,
            device_binding_key(customer, id(2), "bound", addr, time - HOUR),
            serialize(&()).unwrap(),
        ),
        (
            tables::DAI_EVIDENCE,
            evidence_key(customer, "evidence", addr, time, Kind::DnsName, &hash),
            serialize(&EvidenceRow {
                slot_start: time,
                sensor: A.to_string(),
                body: body.clone(),
                first_seen: time,
                verified: false,
                logon: None,
                arp: None,
                exclusion_end: None,
                choice: None,
                duid_endpoint: None,
                reply: None,
            })
            .unwrap(),
        ),
        (
            tables::DAI_DEVICE_ALIASES,
            alias_key(customer, id(3)),
            serialize(&AliasRow {
                current: id(2),
                time,
                reason: AliasReason::Merged,
            })
            .unwrap(),
        ),
        (
            tables::DAI_DEVICE_CHANGES,
            change_key(customer, id(2), 1),
            serialize(&ChangeEntry {
                kind: ChangeKind::Changed,
                related_device: None,
                fields: Vec::new(),
                time,
                source: ChangeSource::Operator,
                reason: None,
            })
            .unwrap(),
        ),
        (
            tables::DAI_CONFLICTS,
            identifier_key(customer, &Identifier::mac(&mac)),
            serialize(&conflict_row(&[id(2), id(3)], time, time)).unwrap(),
        ),
        (
            tables::DAI_SERVICES,
            service_key(customer, id(2), 80, 6),
            serialize(&ServiceRow {
                external_client: false,
                first_seen: time,
                last_seen: time,
                removed: false,
            })
            .unwrap(),
        ),
        (
            tables::DAI_SOFTWARE_STRINGS,
            software_key(customer, id(2), 1, 1, "SSH-2.0-x"),
            serialize(&SeenTimes {
                first_seen: time,
                last_seen: time,
            })
            .unwrap(),
        ),
        (
            tables::DAI_DHCP_FINGERPRINTS,
            fingerprint,
            serialize(&observed).unwrap(),
        ),
        (
            tables::DAI_DEVICE_ATTRIBUTES,
            attribute_key(customer, id(2), &body).unwrap(),
            serialize(&AttributeRow {
                observed,
                site: "site".to_string(),
                ip: addr,
            })
            .unwrap(),
        ),
        (
            tables::DAI_IP_STATE,
            address_key(customer, "state", addr),
            serialize(&OrderKey {
                time,
                rank: 1,
                hash,
            })
            .unwrap(),
        ),
        (
            tables::DAI_CHANGE_FEED,
            feed_key(customer, u64::from(n)),
            serialize(&FeedRow {
                recorded_at: time,
                // Not what decides.
                observed_at: NOON,
                change: FeedChange::NewDevice { device: id(2) },
            })
            .unwrap(),
        ),
        (
            tables::DAI_LOGONS,
            logon_key(customer, &logon),
            serialize(&LogonRow {
                success: 1,
                failure: 0,
                unknown: 0,
                first_seen: time,
                last_seen: time,
            })
            .unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_EVIDENCE,
            account_evidence_key(
                customer,
                ("site", addr),
                time,
                id(1),
                AccountEvidenceSource::Ntlm,
            ),
            serialize(&()).unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_ALIASES,
            account_alias_key(customer, id(4)),
            serialize(&AccountAliasRow {
                current: id(1),
                changed: time,
            })
            .unwrap(),
        ),
        (
            tables::DAI_ACCOUNTS,
            // No other row refers to it.
            account_key(customer, id(5)),
            serialize(&AccountRow {
                name: name.clone(),
                name_part: name.clone(),
                realm_form: false,
                forms: vec![name.clone()],
                kind: AccountKind::User,
                kind_source: KindSource::Name,
                operator_privilege: None,
                memberships: BTreeSet::new(),
                last_change: None,
                machine_device: None,
                first_seen: time,
                last_seen: time,
                revision: 0,
                scope: AccountScope::Domain,
            })
            .unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_DEVICES,
            account_device_key(customer, id(1), id(2)),
            serialize(&AccountDeviceRow {
                first: time,
                last: time,
            })
            .unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_BINDINGS,
            binding_key(customer, "site", addr, time - HOUR),
            serialize(&product).unwrap(),
        ),
        (
            tables::DAI_DEVICE_ACCOUNTS,
            device_account_key(customer, id(2), time - HOUR, id(1)),
            serialize(&product).unwrap(),
        ),
        (
            tables::DAI_RADIUS_SESSIONS,
            KeyWriter::default()
                .u32(customer)
                .str("site")
                .ip(addr)
                .str("")
                .str("session")
                .i64(0)
                .finish(),
            serialize(&RadiusSession {
                records: Vec::new(),
                closing: None,
                latest: time,
                capped: false,
                ips: Vec::new(),
                bindings: Vec::new(),
                account_bindings: Vec::new(),
                device_accounts: Vec::new(),
                device_peers: Vec::new(),
            })
            .unwrap(),
        ),
        (
            tables::DAI_NETBIOS_REALMS,
            KeyWriter::default().u32(customer).str(&name).finish(),
            serialize(&RealmsRow {
                mapping: None,
                learned: BTreeMap::from([(
                    "REALM".to_string(),
                    LearnedRealm {
                        users: BTreeSet::new(),
                        first_seen: time,
                        last_seen: time,
                    },
                )]),
            })
            .unwrap(),
        ),
    ]
}

/// Stores a device of `customer` with a name of each of the times `times` and
/// an operator's name, and an identifier an earlier owner left at each of
/// them, and returns the keys of both.
fn named_device(f: &Fixture, customer: u32, times: [i64; 2]) -> (Vec<u8>, Vec<u8>) {
    let device = uuid(customer, 0, 9);
    let name = |value: &str, source, last_seen| DeviceName {
        value: value.to_string(),
        source,
        last_seen,
    };
    let key = device_key(customer, device);
    f.put(
        tables::DAI_DEVICES,
        &key,
        &DeviceRow {
            identifiers: Vec::new(),
            names: vec![
                name("a", NameSource::Dhcp, times[0]),
                name("b", NameSource::Dhcp, times[1]),
                name("operator", NameSource::Operator, 0),
            ],
            dhcp_server_seen: None,
            first_seen: Some(NOON),
            last_seen: Some(NOON),
            created: NOON,
            verdict: Verdict::Observed,
            activity: Activity::Active,
            origin: Origin::Observation,
            operator_asset_id: None,
            tags: Vec::new(),
            owner: None,
            criticality: None,
            memo: String::new(),
            fixed_ips: BTreeSet::new(),
            operator_classification: DaiOperatorClassification::default(),
            version: 1,
        },
    );
    let identifier = identifier_key(customer, &mac_id(9));
    f.put(
        tables::DAI_DEVICE_IDENTIFIERS,
        &identifier,
        &IdentifierRow {
            device: None,
            last_confirmed: NOON,
            earlier_owners: times
                .iter()
                .map(|left| EarlierOwner {
                    device: uuid(customer, 0, 8),
                    left: *left,
                })
                .collect(),
        },
    );
    (key, identifier)
}

fn row<T: serde::de::DeserializeOwned>(f: &Fixture, family: &str, key: &[u8]) -> T {
    let db = f.db();
    let value = db
        .get_cf(db.cf_handle(family).unwrap(), key)
        .unwrap()
        .expect("the row is stored");
    tables::deserialize(&value).unwrap()
}

#[test]
fn one_run_applies_to_each_customer_its_own_period_in_every_table() {
    let f = periods();
    let now = NOON;
    let mut cases = Vec::new();
    let mut named = Vec::new();
    for (customer, days) in PERIODS {
        let start = now - days * DAY;
        // A logon is compared by date, so one of any time of the date stays.
        let date = date_of(start).unwrap();
        let kept = customer_rows(customer, 1, start, date);
        let expired = customer_rows(customer, 2, start - 1, date - 1);
        f.store_rows(&kept);
        f.store_rows(&expired);
        cases.extend(kept.into_iter().map(|row| (customer, row, true)));
        cases.extend(expired.into_iter().map(|row| (customer, row, false)));
        named.push((
            start,
            named_device(&f, customer, [start - 1, start]),
            customer,
        ));
    }
    for (customer, (family, key, _), _) in &cases {
        assert!(f.has(family, key), "{family} of customer {customer}");
    }
    f.retention(now);
    for (customer, (family, key, _), stays) in &cases {
        assert_eq!(
            f.has(family, key),
            *stays,
            "{family} of customer {customer}"
        );
    }
    for (start, (device, identifier), customer) in named {
        let device: DeviceRow = row(&f, tables::DAI_DEVICES, &device);
        assert_eq!(
            device
                .names
                .iter()
                .map(|name| (name.source, name.last_seen))
                .collect::<Vec<_>>(),
            [(NameSource::Dhcp, start), (NameSource::Operator, 0)],
            "customer {customer}"
        );
        let identifier: IdentifierRow = row(&f, tables::DAI_DEVICE_IDENTIFIERS, &identifier);
        assert_eq!(
            identifier
                .earlier_owners
                .iter()
                .map(|owner| owner.left)
                .collect::<Vec<_>>(),
            [start],
            "customer {customer}"
        );
    }
}

#[test]
fn one_run_ends_the_dhcp_server_flag_by_the_period_of_each_customer() {
    let f = periods();
    let mut cases = Vec::new();
    for (customer, days) in PERIODS {
        let start = NOON - days * DAY;
        let (named, _) = named_device(&f, customer, [NOON, NOON]);
        for (n, seen, left) in [
            (1, start - 1, None),
            (2, start, Some(start)),
            (3, start + 1, Some(start + 1)),
        ] {
            let mut device: DeviceRow = row(&f, tables::DAI_DEVICES, &named);
            device.dhcp_server_seen = Some(seen);
            let key = device_key(customer, uuid(customer, n, 9));
            f.put(tables::DAI_DEVICES, &key, &device);
            device.dhcp_server_seen = left;
            device.version += u64::from(left.is_none());
            cases.push((customer, key, device));
        }
    }
    // The second run changes nothing.
    for _ in 0..2 {
        f.retention(NOON);
        for (customer, key, expected) in &cases {
            let device: DeviceRow = row(&f, tables::DAI_DEVICES, key);
            assert_eq!(device, *expected, "customer {customer}");
        }
    }
}

#[test]
fn summaries_follow_the_current_customer_of_their_sensor() {
    let f = periods();
    // B was CUSTOMER's, whose period is 90 days.
    move_node(f.db(), "b", LONG);
    let mut cases = Vec::new();
    for (sensor, days) in [
        (A, 90),
        (B, 365),
        (D, 180),
        (E, 365),
        (SHARED, 180),
        (GONE, 180),
    ] {
        for (n, (age, stays)) in (0..).zip([(days * DAY, true), (days * DAY + 1, false)]) {
            let row = summary_row(sensor, n, NOON - age);
            f.store_rows(std::slice::from_ref(&row));
            cases.push((sensor, row, stays));
        }
    }
    f.retention(NOON);
    for (sensor, (family, key, _), stays) in &cases {
        assert_eq!(f.has(family, key), *stays, "{family} of {sensor}");
    }
}

#[test]
fn a_sensor_that_moves_after_the_scan_keeps_what_its_new_customer_keeps() {
    let f = periods();
    let rows = [
        summary_row(A, 1, NOON - 100 * DAY),
        summary_row(A, 2, NOON - 400 * DAY),
    ];
    f.store_rows(&rows);
    set_sensor_rows_scanned_hook(Box::new(|db| move_node(db, "a", LONG)));
    f.retention(NOON);
    assert_eq!(f.are_stored(&rows), [true, false]);
}

/// Returns rows of [`CUSTOMER`] and of its sensor [`A`] as old as `age`.
fn aged(n: u8, age: i64) -> Vec<Stored> {
    let time = NOON - age;
    let mut rows = customer_rows(CUSTOMER, n, time, date_of(time).unwrap());
    rows.push(summary_row(A, n, time));
    rows
}

fn all(f: &Fixture, rows: &[Stored], stored: bool) -> bool {
    f.are_stored(rows).iter().all(|found| *found == stored)
}

#[test]
fn a_change_of_the_period_takes_effect_at_the_next_run() {
    // A shorter period deletes in the next run, not in the save, and a longer
    // one afterwards brings nothing back.
    let f = setup();
    let (recent, old) = (aged(1, 80 * DAY), aged(2, 100 * DAY));
    f.store_rows(&recent);
    f.store_rows(&old);
    f.retention(NOON);
    assert!(all(&f, &old, true));
    save_days(&f.dai(), CUSTOMER, true, 90);
    assert!(all(&f, &old, true));
    f.retention(NOON);
    assert!(all(&f, &old, false));
    save_days(&f.dai(), CUSTOMER, true, 365);
    f.retention(NOON);
    assert!(all(&f, &old, false));
    assert!(all(&f, &recent, true));
    drop(f);

    // A longer period keeps what is still stored, also when a shorter one was
    // saved in between without a run.
    let f = setup();
    let (old, older) = (aged(1, 300 * DAY), aged(2, 370 * DAY));
    f.store_rows(&old);
    f.store_rows(&older);
    save_days(&f.dai(), CUSTOMER, true, 90);
    save_days(&f.dai(), CUSTOMER, true, 365);
    f.retention(NOON);
    assert!(all(&f, &old, true));
    assert!(all(&f, &older, false));
}

#[test]
fn a_run_keeps_the_periods_it_started_with() {
    for (before, during, stays) in [(365, 90, true), (90, 365, false)] {
        let f = setup();
        save_days(&f.dai(), CUSTOMER, true, before);
        let rows = aged(1, 100 * DAY);
        f.store_rows(&rows);
        // The save commits while the run deletes this expired pending row,
        // before it comes to any row of the history.
        let pending = NOON - 31 * DAY;
        f.enqueue(A, &dns("pending", "10.0.0.1"), pending, pending);
        set_pending_scanned_hook(Box::new(move |db| {
            save_days(&open_dai(db), CUSTOMER, true, during);
        }));
        f.retention(NOON);
        assert_eq!(
            f.dai().settings(CUSTOMER).unwrap().history_retention_days,
            during
        );
        assert!(all(&f, &rows, stays), "{before} to {during} days");
        // The next run has the new one.
        f.store_rows(&rows);
        f.retention(NOON);
        assert!(all(&f, &rows, !stays), "{during} days");
    }
}

#[test]
fn what_a_stored_binding_rests_on_stays_under_any_period() {
    for days in [90_u32, 365] {
        let f = setup();
        f.update_settings(|update| {
            update.evidence_aging_secs = 86_400;
            update.history_retention_days = Some(days);
        });
        let period = i64::from(days) * DAY;
        let forever = |time, addr, n| Lease {
            secs: Some(u32::MAX),
            ..Lease::ack(time, addr, n)
        };
        // An open binding, and one that ended.
        f.applied(A, &forever(NOON, "10.0.0.2", 2));
        f.applied(A, &Lease::ack(NOON, "10.0.0.1", 1));
        f.applied(A, &Lease::release(m(1), "10.0.0.1", 1));
        // MACs that moved to a new device by aging: the old device of 4 keeps
        // its binding, the old device of 3 does not.
        f.applied(A, &Lease::ack(NOON, "10.0.0.3", 3));
        f.applied(A, &Lease::ack(NOON + 2 * DAY, "10.0.0.3", 3));
        f.applied(A, &forever(NOON, "10.0.0.4", 4));
        f.applied(A, &forever(NOON + 2 * DAY, "10.0.0.5", 4));
        let owners = |n| f.identifier(&mac_id(n)).unwrap().earlier_owners.len();
        let evidence_at = |addr| {
            f.rows(tables::DAI_EVIDENCE)
                .iter()
                .filter(|(key, _)| decode_evidence_key(key).unwrap().ip == ip(addr))
                .count()
        };

        f.retention(NOON + 2 * DAY + period);
        assert_eq!((owners(3), owners(4)), (1, 1), "{days} days");
        f.retention(NOON + 2 * DAY + period + 1);
        assert_eq!((owners(3), owners(4)), (0, 1), "{days} days");
        assert_eq!(evidence_at("10.0.0.1"), 0);
        assert_eq!(evidence_at("10.0.0.2"), 1);
        assert_eq!(evidence_at("10.0.0.4"), 1);
        // A late RELEASE replays the open binding from its evidence.
        f.applied(A, &Lease::release(NOON + 3 * DAY, "10.0.0.2", 2));
        assert_eq!(f.spans("10.0.0.2"), [(NOON, Some(NOON + 3 * DAY))]);
    }
}

/// Returns the accounts of [`CUSTOMER`], and those its logons, account
/// evidence, account aliases, account bindings, device account sessions and
/// devices accounts used name.
fn accounts_and_named(f: &Fixture) -> (BTreeSet<Uuid>, BTreeSet<Uuid>) {
    let rows = |family| f.rows_of(family, CUSTOMER);
    let accounts = rows(tables::DAI_ACCOUNTS)
        .iter()
        .map(|(key, _)| decode_account_key(key).unwrap().1)
        .collect();
    let mut named = BTreeSet::new();
    named.extend(
        rows(tables::DAI_LOGONS)
            .iter()
            .map(|(key, _)| decode_logon_key(key).unwrap().1.account),
    );
    named.extend(
        rows(tables::DAI_ACCOUNT_EVIDENCE)
            .iter()
            .map(|(key, _)| decode_account_evidence_key(key).unwrap().account),
    );
    named.extend(rows(tables::DAI_ACCOUNT_ALIASES).iter().map(|(_, value)| {
        tables::deserialize::<AccountAliasRow>(value)
            .unwrap()
            .current
    }));
    for family in [tables::DAI_ACCOUNT_BINDINGS, tables::DAI_DEVICE_ACCOUNTS] {
        named.extend(rows(family).iter().map(|(_, value)| {
            tables::deserialize::<RadiusAccountRow>(value)
                .unwrap()
                .account
        }));
    }
    named.extend(
        rows(tables::DAI_ACCOUNT_DEVICES)
            .iter()
            .map(|(key, _)| decode_account_device_key(key).unwrap().1),
    );
    (accounts, named)
}

#[test]
fn no_row_names_a_deleted_account_under_any_period() {
    for days in [90_u32, 365] {
        let f = setup();
        f.propose_realm(CUSTOMER, "CORP");
        f.update_settings(|update| update.history_retention_days = Some(days));
        let period = i64::from(days) * DAY;
        // A bound device its accounts use, with logons over three days, a
        // merge that leaves an alias, and a RADIUS session.
        f.applied(
            A,
            &Lease {
                secs: Some(u32::MAX),
                ..Lease::ack(NOON, "10.0.0.1", 1)
            },
        );
        for day in 0..3 {
            let time = NOON + HOUR + day * DAY;
            f.observed(A, &ntlm("10.0.0.1"), time, time);
            f.observed(
                A,
                &krb("10.0.0.1", "corp.local", "user", 11, 0),
                time + MINUTE,
                time + MINUTE,
            );
        }
        f.store
            .replace_dai_netbios_realms(
                CUSTOMER,
                0,
                &[crate::DaiNetbiosRealm {
                    domain: "CORP".to_string(),
                    realm: "CORP.LOCAL".to_string(),
                }],
                NOON + 4 * DAY,
            )
            .unwrap();
        let session = NOON + 5 * DAY;
        for (time, status) in [
            (session, review_protocol::types::DaiAcctStatus::Start),
            (
                session + 10 * MINUTE,
                review_protocol::types::DaiAcctStatus::Stop,
            ),
        ] {
            f.observed(A, &radius(time, status, Some("10.0.0.9")), time, time);
        }
        for family in [
            tables::DAI_LOGONS,
            tables::DAI_ACCOUNT_EVIDENCE,
            tables::DAI_ACCOUNT_ALIASES,
            tables::DAI_ACCOUNT_BINDINGS,
            tables::DAI_DEVICE_ACCOUNTS,
            tables::DAI_ACCOUNT_DEVICES,
        ] {
            assert!(f.count(family) > 0, "{family}");
        }
        assert_eq!(f.count(tables::DAI_ACCOUNTS), 2);

        let mut left = Vec::new();
        for hours in 0..=(7 * 24) {
            f.retention(NOON + period + hours * HOUR);
            let (accounts, named) = accounts_and_named(&f);
            assert!(
                named.is_subset(&accounts),
                "{days} days and {hours} hours: {named:?}"
            );
            left.push(accounts.len());
        }
        // One account after the other goes, both only once nothing names it.
        left.dedup();
        assert_eq!(left, [2, 1, 0], "{days} days");
        assert_eq!(accounts_and_named(&f).1, BTreeSet::new());
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One row on each side of every limit.
fn the_other_periods_do_not_follow_the_setting() {
    for days in [90, 365] {
        let f = setup();
        save_days(&f.dai(), CUSTOMER, true, days);
        // The device is seen last at NOON - 90 days, and a nanosecond before.
        f.applied(A, &Lease::ack(NOON - 90 * DAY, "10.0.0.1", 1));
        f.applied(A, &Lease::ack(NOON - 90 * DAY - 300 * NS, "10.0.0.2", 2));
        // Per-slot observations, by the start of their slot.
        let observation = |n: u8, slot: i64| {
            let seen = seen_row(n, slot);
            let hash = identifier_hash(&seen.body).unwrap();
            let key = observation_key(A, Kind::DnsName, slot, &hash, None);
            f.put(
                tables::DAI_OBSERVATIONS,
                &key,
                &ObservationRow {
                    customer_id: CUSTOMER,
                    site: "site".to_string(),
                    body: seen.body,
                    first_seen: slot,
                    last_seen: slot,
                    count: 1,
                },
            );
            key
        };
        // As every sensor and kind with observations has one.
        f.put(
            tables::DAI_CURSORS,
            &pair_key(A, Kind::DnsName),
            &CursorRow::at(NOON).unwrap(),
        );
        let recent = observation(1, NOON - 7 * DAY);
        let folded = observation(2, NOON - 7 * DAY - 300 * NS);
        // Pending observations and daily counts of 30 days.
        for (name, slot) in [
            ("recent", NOON - 30 * DAY),
            ("old", NOON - 30 * DAY - 300 * NS),
        ] {
            f.enqueue(A, &dns(name, "10.0.0.3"), slot, slot);
        }
        let date = date_of(NOON).unwrap();
        let counter =
            |date| counter_key(CUSTOMER, DaiCounterKind::FilteredAtReceipt.number(), date);
        for date in [date - 30, date - 31] {
            f.put(tables::DAI_COUNTERS, &counter(date), &1_u64);
        }
        // Dismissed duplicate candidates of 365 days, in their stored form.
        let pair = |n: u8, dismissed: i64| {
            let key = KeyWriter::default()
                .u32(CUSTOMER)
                .uuid(uuid(CUSTOMER, n, 1))
                .uuid(uuid(CUSTOMER, n, 2))
                .finish();
            f.put(
                tables::DAI_DUPLICATE_CANDIDATES,
                &key,
                &(
                    BTreeSet::<crate::DaiDuplicateEvidence>::new(),
                    dismissed,
                    crate::DaiDuplicateCandidateState::Dismissed,
                    Some(dismissed),
                ),
            );
            key
        };
        let kept_pair = pair(1, NOON - 365 * DAY);
        let old_pair = pair(2, NOON - 365 * DAY - 1);

        // Shared-IP candidates in their stored form: open ones of 30 days by
        // their last date, dismissed ones of 365 days.
        let candidate = |n: u8, last_date: i32, dismissed: Option<i64>| {
            let key = address_key(CUSTOMER, "site", ip(&format!("10.0.1.{n}")));
            let state = if dismissed.is_some() {
                crate::DaiSharedIpCandidateState::Dismissed
            } else {
                crate::DaiSharedIpCandidateState::Open
            };
            let last_date = i64::from(last_date);
            f.put(
                tables::DAI_SHARED_IP_CANDIDATES,
                &key,
                &(
                    last_date,
                    last_date,
                    BTreeSet::<crate::DaiOsFamily>::new(),
                    state,
                    dismissed,
                ),
            );
            key
        };
        let kept_candidates = [
            candidate(1, date - 30, None),
            candidate(2, 0, Some(NOON - 365 * DAY)),
        ];
        let old_candidates = [
            candidate(3, date - 31, None),
            candidate(4, 0, Some(NOON - 365 * DAY - 1)),
        ];
        // Coverage days: 30 dates, today included.
        let coverage = |date| {
            let key = daily_key(CUSTOMER, date, "site");
            f.put(
                tables::DAI_COVERAGE_DAILY,
                &key,
                &DaiCoverageCounts::default(),
            );
            key
        };
        let (kept_day, old_day) = (coverage(date - 29), coverage(date - 30));

        let (first, second) = (f.owner(1), f.owner(2));
        f.retention(NOON);
        assert_eq!(f.device(first).activity, Activity::Active, "{days} days");
        assert_eq!(f.device(second).activity, Activity::NotSeen, "{days} days");
        assert!(f.has(tables::DAI_OBSERVATIONS, &recent));
        assert!(!f.has(tables::DAI_OBSERVATIONS, &folded));
        assert_eq!(f.count(tables::DAI_OBSERVATION_SUMMARIES), 1);
        assert_eq!(f.count(tables::DAI_PENDING), 1);
        assert!(f.has(tables::DAI_COUNTERS, &counter(date - 30)));
        assert!(!f.has(tables::DAI_COUNTERS, &counter(date - 31)));
        assert!(f.has(tables::DAI_DUPLICATE_CANDIDATES, &kept_pair));
        assert!(!f.has(tables::DAI_DUPLICATE_CANDIDATES, &old_pair));
        for key in &kept_candidates {
            assert!(f.has(tables::DAI_SHARED_IP_CANDIDATES, key));
        }
        for key in &old_candidates {
            assert!(!f.has(tables::DAI_SHARED_IP_CANDIDATES, key));
        }
        assert!(f.has(tables::DAI_COVERAGE_DAILY, &kept_day));
        assert!(!f.has(tables::DAI_COVERAGE_DAILY, &old_day));
    }
}

/// Returns a row of every short-lived table that a fixed period decides by
/// the age of the row, `age` before [`NOON`]; those kept by date or hour are
/// in [`dated_rows`]. Rows of different `n` share no key.
fn short_lived_rows(n: u8, age: ShortAges) -> Vec<Stored> {
    let site = format!("site{n}");
    let addr = ip(&format!("10.2.0.{n}"));
    let created = NOON - age.send;
    // A send and its staged part.
    let send = KeyWriter::default()
        .str(A)
        .dai_kind(Kind::DnsName)
        .i64(NOON)
        .u64(u64::from(n))
        .finish();
    // The stored form of a send without marks.
    let send_row = (
        1_u32,
        BTreeSet::<u32>::new(),
        (0_u64, 0_u64, 0_u64),
        (
            (
                None::<i64>,
                Vec::<()>::new(),
                None::<u64>,
                None::<i64>,
                0_i64,
            ),
            // The numbers of observations left out.
            (0_u64, 0_u64),
        ),
        created,
        false,
        Vec::<()>::new(),
    );
    let netbios = KeyWriter::default()
        .u32(CUSTOMER)
        .str(&site)
        .ip(addr)
        .i64(NOON - age.netbios)
        .byte(1)
        .finish();
    vec![
        (
            tables::DAI_SEND_PARTS,
            part_key(&send, 0),
            serialize(&()).unwrap(),
        ),
        (tables::DAI_SLOT_SENDS, send, serialize(&send_row).unwrap()),
        (
            tables::DAI_NETBIOS_PENDING,
            netbios,
            serialize(&Vec::<()>::new()).unwrap(),
        ),
        (
            tables::DAI_ARP_MACS,
            arp_mac_key(CUSTOMER, &site, "02:00:00:00:00:01", None),
            serialize(&ArpMacRow::from([(addr, NOON - age.arp_count)])).unwrap(),
        ),
        (
            tables::DAI_ARP_IPS,
            address_key(CUSTOMER, &site, addr),
            serialize(&ArpCandidate {
                mac: "02:00:00:00:00:01".to_string(),
                slot_start: NOON,
                written: NOON - age.arp_candidate,
            })
            .unwrap(),
        ),
    ]
}

/// The ages of the rows of [`short_lived_rows`].
#[derive(Clone, Copy)]
struct ShortAges {
    send: i64,
    netbios: i64,
    arp_count: i64,
    arp_candidate: i64,
}

/// Returns a row of every table whose rows are kept for 30 days by their
/// date, dated `date`, and an ARP creation count of the UTC hour `hour`.
fn dated_rows(date: i32, hour: i64) -> Vec<Stored> {
    let net = "10.2.0.0/24".parse().unwrap();
    let evidence = review_protocol::types::DaiRangeEvidence::Sensor;
    let active_daily = KeyWriter::default()
        .u32(CUSTOMER)
        .str("site")
        .date(date)
        .byte(1)
        .finish();
    let creations = KeyWriter::default()
        .u32(CUSTOMER)
        .str("site")
        .i64(hour)
        .finish();
    // Retention decides these by their keys alone.
    [
        (tables::DAI_ACTIVE_QUERY_DAILY, active_daily),
        (
            tables::DAI_RANGE_BLOCKS,
            block_key(CUSTOMER, A, date, evidence, net),
        ),
        (
            tables::DAI_RANGE_SUBNETS,
            subnet_key(CUSTOMER, A, date, net),
        ),
        (tables::DAI_RANGE_DAYS, day_key(A, date, evidence)),
        (tables::DAI_ARP_CREATIONS, creations),
    ]
    .into_iter()
    .map(|(family, key)| (family, key, serialize(&()).unwrap()))
    .collect()
}

#[test]
fn the_short_lived_rows_do_not_follow_the_setting() {
    let limits = ShortAges {
        send: DAY,
        netbios: 70 * MINUTE,
        arp_count: DAY,
        arp_candidate: HOUR,
    };
    let past = ShortAges {
        send: limits.send + 1,
        netbios: limits.netbios + 1,
        arp_count: limits.arp_count + 1,
        arp_candidate: limits.arp_candidate + 1,
    };
    let date = date_of(NOON).unwrap();
    let hour = NOON.div_euclid(HOUR) * HOUR;
    let mut kept = short_lived_rows(1, limits);
    kept.extend(dated_rows(date - 30, hour));
    let mut old = short_lived_rows(2, past);
    old.extend(dated_rows(date - 31, hour - HOUR));
    // The re-extract marks of a cursor, by the start of their slot.
    let cursor = pair_key(A, Kind::DnsName);
    let (kept_mark, old_mark) = (NOON - 30 * DAY, NOON - 30 * DAY - 1);

    for days in [90, 365] {
        let f = setup();
        save_days(&f.dai(), CUSTOMER, true, days);
        f.store_rows(&kept);
        f.store_rows(&old);
        f.put(
            tables::DAI_CURSORS,
            &cursor,
            &CursorRow {
                cursor: NOON,
                marks: BTreeMap::from([(old_mark, 1), (kept_mark, 2)]),
                ..CursorRow::default()
            },
        );
        f.retention(NOON);
        for (family, key, _) in &kept {
            assert!(f.has(family, key), "{days} days: {family}");
        }
        for (family, key, _) in &old {
            assert!(!f.has(family, key), "{days} days: {family}");
        }
        let dai = f.dai();
        let row: CursorRow = dai
            .read(|txn| Dai::get_row(txn, &dai.cursors, &cursor))
            .unwrap()
            .unwrap();
        assert_eq!(row.marks, BTreeMap::from([(kept_mark, 2)]), "{days} days");
    }
}

#[test]
fn settings_stored_without_the_period_are_an_error_and_delete_nothing() {
    for revision in [0, 1, 300, u64::MAX] {
        let f = setup();
        let rows = aged(1, 400 * DAY);
        f.store_rows(&rows);
        let stored = f.dai().settings(CUSTOMER).unwrap();
        // The fields of a row stored before the period was one, in order.
        f.put(
            tables::DAI_CUSTOMER_SETTINGS,
            &customer_key(OTHER),
            &(
                stored.device_account_identification,
                stored.last_enabled_time,
                stored.first_enabled_time,
                stored.observation_kinds,
                stored.inactivity_multiplier,
                stored.no_lease_inactivity_secs,
                stored.evidence_aging_secs,
                stored.kerberos_preauth_realms,
                stored.coverage_alert_percent,
                [revision, 0, revision, 0],
            ),
        );
        assert!(f.store.dai_settings(OTHER).is_err());
        assert!(f.store.dai().apply_whole_retention(NOON).is_err());
        assert!(all(&f, &rows, true));
    }
}

mod step_tests;
