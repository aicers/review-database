//! Tests of the customer change feed: how its changes are numbered, which
//! changes of a device are written and which are not, and its reads,
//! retention, deletion and restore.

mod first_use_tests;

use std::{
    collections::{BTreeSet, HashSet},
    slice::from_ref,
};

use super::super::super::{
    change_feed::{FeedRow, feed_key, push_classification},
    unknown_fingerprints::set_after_read_snapshot_hook,
};
use super::*;
use crate::{
    DAI_CHANGE_FEED_MAX_EXAMINED, DaiCurrentIp, DaiDeviceCheck, DaiDeviceRole, DaiFeedAccount,
    DaiFeedChange, DaiFeedChangeKind, DaiFeedDevice, DaiFeedError, DaiFeedOrder, DaiFeedPage,
    DaiFeedRequest, DaiInferredRole, DaiInferredValue, DaiOperatorClassification, DaiTimeRange,
    PackPatternRule,
};

const FEED: &str = super::super::super::super::DAI_CHANGE_FEED;
const HEADS: &str = super::super::super::super::DAI_CHANGE_FEED_HEADS;
/// The learning period: 7 days.
const LEARNING: i64 = 7 * DAY;
const EMPTY_FEED: [FeedChange; 0] = [];

/// Changes `pack` so that an SSDP server text `<value>-<grade>` yields that
/// device type or OS family at that grade, and a role comes at low from port
/// 5353, at medium from port 53, and from the DHCP vendor class `Print`.
fn feed_pack(pack: &mut ClassificationPack) {
    pack.ssdp.clear();
    let types = ["printer", "media", "mobile"].map(|value| ("device_type", value));
    let families = ["windows", "bsd", "macos"].map(|value| ("os_family", value));
    for (field, value) in types.into_iter().chain(families) {
        for grade in [
            DaiConfidence::Low,
            DaiConfidence::Medium,
            DaiConfidence::High,
        ] {
            pack.ssdp.push(PackPatternRule {
                id: format!("ssdp-{value}-{grade}"),
                pattern: format!("^{value}-{grade}$"),
                result: serde_json::from_value(serde_json::json!({ field: value })).unwrap(),
                grade,
            });
        }
    }
    pack.roles = serde_json::from_value(serde_json::json!([
        {"id": "dns-low", "role": "dns_server", "grade": "low",
         "any_service": [{"port": 5353, "proto": "tcp"}]},
        {"id": "dns-medium", "role": "dns_server", "grade": "medium",
         "any_service": [{"port": 53, "proto": "tcp"}]},
        {"id": "print-low", "role": "printer", "grade": "low",
         "any_service": [{"port": 9100, "proto": "tcp"}]},
        {"id": "print-high", "role": "printer", "grade": "high",
         "dhcp_vendor_class": "^Print$"},
    ]))
    .unwrap();
}

/// Returns a fixture with [`feed_pack`] applied whose customer's learning
/// period ended long before [`NOON`].
fn learned() -> Fixture {
    let f = setup();
    apply_pack(&f.store, "20261218.1", feed_pack);
    enable_at(&f, NOON - 30 * DAY);
    f
}

/// Returns a fixture as [`learned`] with a device holding [`acme`]`(1)` at
/// [`ADDR`], whose creation is no longer in the feed.
fn with_device() -> (Fixture, Uuid) {
    let f = learned();
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    let device = f.holder(acme(1));
    f.clear_feed();
    (f, device)
}

fn ssdp(server: &str) -> Body {
    override_tests::ssdp_at(ADDR, server)
}

/// Returns a DHCP fingerprint of `mac` with the vendor class `Print`.
fn print_class(mac: [u8; 6]) -> Body {
    let mut body = fingerprint(mac);
    if let Body::DhcpFingerprint { class_id, .. } = &mut body {
        *class_id = b"Print".to_vec();
    }
    body
}

fn roles(roles: &[DaiDeviceRole]) -> BTreeSet<DaiDeviceRole> {
    roles.iter().copied().collect()
}

fn uuid(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn created(device: Uuid) -> FeedChange {
    FeedChange::NewDevice { device }
}

/// Returns "now" in microseconds, the least number a change gets at `now`.
fn micros(now: i64) -> u64 {
    u64::try_from(now / 1_000).unwrap()
}

fn append(dai: &Dai<'_>, customer: u32, now: i64, changes: &[FeedChange]) {
    dai.write(|txn| dai.append_changes(txn, customer, now, now, changes.to_vec()))
        .unwrap();
}

fn request(order: DaiFeedOrder, from: Option<u64>, limit: usize) -> DaiFeedRequest {
    DaiFeedRequest {
        order,
        from,
        limit,
        kinds: None,
        recorded: None,
    }
}

const OLDEST: DaiFeedOrder = DaiFeedOrder::OldestFirst;
const NEWEST: DaiFeedOrder = DaiFeedOrder::NewestFirst;

fn numbers(page: &DaiFeedPage) -> Vec<u64> {
    page.changes.iter().map(|change| change.number).collect()
}

/// Returns a device only the id is left of.
fn bare(device: Uuid) -> DaiFeedDevice {
    DaiFeedDevice {
        device,
        representative_name: None,
        current_ips: Vec::new(),
    }
}

/// Returns an account only the id is left of.
fn nameless(account: Uuid) -> DaiFeedAccount {
    DaiFeedAccount {
        account,
        name: None,
    }
}

impl Fixture {
    /// Returns the stored feed of `customer`, by number.
    pub(super) fn feed_of(&self, customer: u32) -> Vec<(u64, FeedRow)> {
        self.rows_of(FEED, customer)
            .into_iter()
            .map(|(key, value)| {
                let mut reader = KeyReader::new(&key);
                reader.u32().unwrap();
                (
                    reader.u64().unwrap(),
                    super::super::super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the last number of `customer`, if it has a head row.
    fn head(&self, customer: u32) -> Option<u64> {
        self.rows_of(HEADS, customer)
            .first()
            .map(|(_, value)| super::super::super::super::deserialize(value).unwrap())
    }

    /// Returns the changes in the feed of [`CUSTOMER`], in order.
    pub(super) fn written(&self) -> Vec<FeedChange> {
        self.feed_of(CUSTOMER)
            .into_iter()
            .map(|(_, row)| row.change)
            .collect()
    }

    /// Returns what applying `body`, seen at `time`, writes to the feed.
    fn writes(&self, body: &Body, time: i64) -> Vec<FeedChange> {
        self.clear_feed();
        observe(&self.store, body, time, NOON);
        self.written()
    }

    fn page(&self, request: &DaiFeedRequest) -> DaiFeedPage {
        self.store.dai_change_feed(CUSTOMER, request, NOW).unwrap()
    }

    /// Reads the feed page by page, and returns every change's number.
    fn read_all(&self, request: &DaiFeedRequest) -> Vec<u64> {
        let mut request = request.clone();
        let mut found = Vec::new();
        loop {
            let page = self.page(&request);
            assert!(page.changes.len() <= request.limit);
            found.extend(numbers(&page));
            match page.next_number {
                Some(next) => request.from = Some(next),
                None => return found,
            }
        }
    }
}

// ---- Numbering ----

#[test]
fn concurrent_applications_number_their_changes_in_commit_order() {
    let f = setup();
    enable_at(&f, NOON - 30 * DAY);
    f.lease(A, &Lease::ack(t(10), "10.0.0.1", 1));
    // Another application commits between the reads and the commit of this
    // one, whose first attempt had numbered its change alike.
    set_before_apply_commit_hook(Box::new(move |db| {
        let dai = open_dai(db);
        let body = Lease::ack(t(20), "10.0.0.2", 2).body();
        enqueue_in(&dai, B, NOON, &body, t(20), t(20));
        dai.apply_slot(B, NOON, 500, NOON).unwrap();
    }));
    f.apply(A, NOON);
    let feed = f.feed_of(CUSTOMER);
    assert_eq!(f.written(), [created(f.owner(2)), created(f.owner(1))]);
    assert_eq!(feed[0].0, micros(NOON));
    assert_eq!(feed[1].0, micros(NOON) + 1);
    assert_eq!(f.head(CUSTOMER), Some(micros(NOON) + 1));
    assert_eq!(f.devices().len(), 2);
}

#[test]
fn a_number_exceeds_every_earlier_one_of_the_customer_only() {
    let f = setup();
    let dai = f.dai();
    let one = created(uuid(1));
    let last = |customer| f.head(customer).unwrap();
    append(&dai, CUSTOMER, NOON, &[one.clone(), one.clone()]);
    assert_eq!(last(CUSTOMER), micros(NOON) + 1);
    // The clock goes back, also before the epoch.
    append(&dai, CUSTOMER, NOON - DAY, from_ref(&one));
    assert_eq!(last(CUSTOMER), micros(NOON) + 2);
    append(&dai, CUSTOMER, -DAY, from_ref(&one));
    assert_eq!(last(CUSTOMER), micros(NOON) + 3);
    // Another customer's numbers are its own.
    append(&dai, OTHER, NOON - DAY, from_ref(&one));
    assert_eq!(last(OTHER), micros(NOON - DAY));
    assert_eq!(last(CUSTOMER), micros(NOON) + 3);
    append(&dai, OTHER, -DAY, from_ref(&one));
    assert_eq!(last(OTHER), micros(NOON - DAY) + 1);
    // Nothing to append gives no number.
    append(&dai, CUSTOMER, NOON + DAY, &[]);
    assert_eq!(last(CUSTOMER), micros(NOON) + 3);
    append(&dai, CUSTOMER, NOON + DAY, &[one]);
    assert_eq!(last(CUSTOMER), micros(NOON + DAY));
    let numbers: Vec<u64> = f.feed_of(CUSTOMER).iter().map(|(n, _)| *n).collect();
    assert_eq!(numbers.len(), 5);
    assert!(numbers.is_sorted_by(|a, b| a < b));
}

#[test]
fn a_restored_store_keeps_its_feed_and_numbers_above_what_it_gave_later() {
    let mut f = setup();
    let one = created(uuid(1));
    append(&f.dai(), CUSTOMER, NOON, &[one.clone(), one.clone()]);
    let rows = (f.rows(FEED), f.rows(HEADS));
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    append(&f.dai(), CUSTOMER, m(1), &[one.clone(), one.clone()]);
    let given = f.head(CUSTOMER).unwrap();
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!((f.rows(FEED), f.rows(HEADS)), rows);
    append(&f.dai(), CUSTOMER, m(2), &[one]);
    assert!(f.head(CUSTOMER).unwrap() > given);
}

// ---- The kinds written ----

#[test]
fn a_new_device_is_written_with_its_two_times() {
    let f = learned();
    observe(&f.store, &ack(m(0), acme(1)), m(0), m(7));
    let device = f.holder(acme(1));
    let row = |observed_at, change| FeedRow {
        recorded_at: m(7),
        observed_at,
        change,
    };
    assert_eq!(
        f.feed_of(CUSTOMER),
        [(micros(m(7)), row(m(0), created(device)))]
    );
    // Seen again, it is not new.
    observe(&f.store, &ack(m(0), acme(1)), m(0), m(8));
    observe(&f.store, &ack(m(2), acme(1)), m(2), m(8));
    assert_eq!(f.feed_of(CUSTOMER).len(), 1);

    // A late observation numbers after it with its old time, that of the
    // device's change entry. It has the address's bindings replayed, which
    // writes nothing.
    observe(&f.store, &ack(m(-60), acme(2)), m(-60), m(7));
    let late = f.holder(acme(2));
    assert_eq!(f.changes(late)[0].1.time, m(-60));
    assert_eq!(
        f.feed_of(CUSTOMER),
        [
            (micros(m(7)), row(m(0), created(device))),
            (micros(m(7)) + 1, row(m(-60), created(late))),
        ]
    );
}

#[test]
fn a_device_evidence_aging_creates_is_new_and_the_other_loses_its_role() {
    let f = learned();
    f.update_settings(|update| update.evidence_aging_secs = 86_400);
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    let old = f.holder(acme(1));
    let printer = roles(&[DaiDeviceRole::Printer]);
    assert_eq!(
        f.writes(&print_class(acme(1)), m(1)),
        [FeedChange::RolesChanged {
            device: old,
            added: printer.clone(),
            removed: roles(&[]),
        }]
    );
    // Without the MAC only the low rule gives the old device the role.
    assert_eq!(f.writes(&service(9100), m(1)), EMPTY_FEED);

    let later = m(0) + 2 * DAY;
    let changes: Vec<FeedChange> = f.writes(&ack(later, acme(1)), later);
    let new = f.holder(acme(1));
    assert_ne!(old, new);
    let left = f.stored(old).unwrap().roles;
    assert_eq!(
        (left[0].role, left[0].grade),
        (DaiDeviceRole::Printer, Some(DaiConfidence::Low))
    );
    assert_eq!(changes.len(), 3);
    for expected in [
        created(new),
        FeedChange::RolesChanged {
            device: new,
            added: printer.clone(),
            removed: roles(&[]),
        },
        FeedChange::RolesChanged {
            device: old,
            added: roles(&[]),
            removed: printer,
        },
    ] {
        assert!(changes.contains(&expected), "{expected:?} in {changes:?}");
    }
}

#[test]
fn a_type_or_family_change_needs_two_sure_values() {
    let (f, device) = with_device();
    // An empty field, then a low value, then the first sure one.
    for server in ["printer-low", "media-medium", "windows-low", "bsd-medium"] {
        assert_eq!(f.writes(&ssdp(server), m(1)), EMPTY_FEED, "{server}");
    }
    assert_eq!(
        f.writes(&ssdp("mobile-high"), m(2)),
        [FeedChange::DeviceTypeChanged {
            device,
            before: DaiDeviceType::Media,
            after: DaiDeviceType::Mobile,
        }]
    );
    assert_eq!(
        f.writes(&ssdp("macos-high"), m(3)),
        [FeedChange::OsChanged {
            device,
            before: DaiOsFamily::Bsd,
            after: DaiOsFamily::Macos,
        }]
    );
    // The same again, and other support of the same value.
    for server in ["macos-high", "macos-medium", "mobile-medium"] {
        assert_eq!(f.writes(&ssdp(server), m(4)), EMPTY_FEED, "{server}");
    }
    // Into a conflict.
    for server in ["printer-high", "windows-high"] {
        assert_eq!(f.writes(&ssdp(server), m(5)), EMPTY_FEED, "{server}");
    }
    let stored = f.stored(device).unwrap();
    assert!(stored.device_type.in_conflict() && stored.os_family.in_conflict());
}

#[test]
fn a_change_that_passes_through_a_conflict_is_not_written() {
    let (f, device) = with_device();
    for server in ["media-medium", "bsd-medium"] {
        assert_eq!(f.writes(&ssdp(server), m(1)), EMPTY_FEED, "{server}");
    }
    // A second value of the same grade, and then a surer third one.
    for server in ["printer-medium", "windows-medium"] {
        assert_eq!(f.writes(&ssdp(server), m(2)), EMPTY_FEED, "{server}");
    }
    let stored = f.stored(device).unwrap();
    assert!(stored.device_type.in_conflict() && stored.os_family.in_conflict());
    for server in ["mobile-high", "macos-high"] {
        assert_eq!(f.writes(&ssdp(server), m(3)), EMPTY_FEED, "{server}");
    }
    let stored = f.stored(device).unwrap();
    assert_eq!(stored.device_type.value(), Some(&DaiDeviceType::Mobile));
    assert_eq!(stored.os_family.value(), Some(&DaiOsFamily::Macos));
}

#[test]
fn an_os_name_change_alone_is_not_written() {
    let f = override_tests::linux_names();
    enable_at(&f, NOON - 30 * DAY);
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    observe(&f.store, &ssdp("debian"), m(1), NOON);
    let device = f.holder(acme(1));
    assert_eq!(
        f.values(device),
        "- linux:medium Debian:medium 12:medium Acme:low"
    );
    assert_eq!(f.writes(&software(ADDR, UBUNTU), m(2)), EMPTY_FEED);
    assert_eq!(f.values(device), "- linux:high Ubuntu:high - Acme:low");
}

#[test]
fn a_role_is_added_once_its_grade_reaches_medium() {
    let (f, device) = with_device();
    assert_eq!(f.writes(&service(5353), m(1)), EMPTY_FEED);
    assert_eq!(f.stored(device).unwrap().roles.len(), 1);
    assert_eq!(
        f.writes(&service(53), m(2)),
        [FeedChange::RolesChanged {
            device,
            added: roles(&[DaiDeviceRole::DnsServer]),
            removed: roles(&[]),
        }]
    );
    assert_eq!(f.writes(&service(53), m(3)), EMPTY_FEED);
}

/// Returns a classification of pack `version` with the type, family and
/// roles given, each with its grade, `None` that of an operator.
fn classification(
    version: Option<&str>,
    device_type: Option<(DaiDeviceType, Option<DaiConfidence>)>,
    os_family: Option<(DaiOsFamily, Option<DaiConfidence>)>,
    held: &[(DaiDeviceRole, Option<DaiConfidence>)],
) -> DaiDeviceClassification {
    fn field<T>(value: Option<(T, Option<DaiConfidence>)>) -> DaiInferredField<T> {
        DaiInferredField {
            inferred: value.map(|(value, grade)| DaiInferredValue {
                value,
                grade,
                origin: DaiInferenceOrigin::Pack,
            }),
            ..DaiInferredField::default()
        }
    }
    DaiDeviceClassification {
        device_type: field(device_type),
        os_family: field(os_family),
        roles: held
            .iter()
            .map(|(role, grade)| DaiInferredRole {
                role: *role,
                grade: *grade,
                origin: DaiInferenceOrigin::Pack,
                evidence: Vec::new(),
            })
            .collect(),
        pack_version: version.map(|version| version.parse().unwrap()),
        ..DaiDeviceClassification::default()
    }
}

#[test]
fn a_classification_change_is_judged_by_grades_and_pack_versions() {
    use DaiConfidence::{High, Low, Medium};
    use DaiDeviceRole::{DhcpServer, DnsServer, Printer};
    let device = uuid(1);
    let feed = |created, before: &DaiDeviceClassification, after: &DaiDeviceClassification| {
        let mut changes = Vec::new();
        push_classification(&mut changes, device, created, before, after);
        changes
    };
    let v = Some("20261218.1");
    let of = |grade| (DaiDeviceType::Server, grade);
    let to = |grade| (DaiDeviceType::Mobile, grade);
    // Each pair of grades, and whether a change between them is written.
    for (before, after, written) in [
        (Some(Low), Some(High), false),
        (Some(High), Some(Low), false),
        (Some(Medium), Some(Medium), true),
        (None, Some(Medium), true),
        (Some(High), None, true),
        (None, Some(Low), false),
    ] {
        let changes = feed(
            false,
            &classification(v, Some(of(before)), Some((DaiOsFamily::Bsd, before)), &[]),
            &classification(v, Some(to(after)), Some((DaiOsFamily::Ios, after)), &[]),
        );
        let expected = [
            FeedChange::DeviceTypeChanged {
                device,
                before: DaiDeviceType::Server,
                after: DaiDeviceType::Mobile,
            },
            FeedChange::OsChanged {
                device,
                before: DaiOsFamily::Bsd,
                after: DaiOsFamily::Ios,
            },
        ];
        if written {
            assert_eq!(changes, expected, "{before:?} {after:?}");
        } else {
            assert_eq!(changes, EMPTY_FEED, "{before:?} {after:?}");
        }
    }

    // One change holds all of an observation's roles: one gone, one fallen
    // below medium, one risen to it and one an operator set; one of a
    // changed grade above medium is neither.
    let before = classification(
        v,
        None,
        None,
        &[
            (DaiDeviceRole::DomainController, Some(Medium)),
            (DnsServer, Some(High)),
            (DhcpServer, Some(Medium)),
            (Printer, Some(Low)),
        ],
    );
    let after = classification(
        v,
        None,
        None,
        &[
            (DnsServer, Some(Low)),
            (DhcpServer, Some(High)),
            (Printer, Some(Medium)),
            (DaiDeviceRole::IotCandidate, None),
        ],
    );
    let expected = [FeedChange::RolesChanged {
        device,
        added: roles(&[Printer, DaiDeviceRole::IotCandidate]),
        removed: roles(&[DaiDeviceRole::DomainController, DnsServer]),
    }];
    assert_eq!(feed(false, &before, &after), expected);

    // With another pack version on either side, nothing is, except for a
    // device just created.
    for (one, two) in [
        (Some("20261217.1"), v),
        (Some("20261219.1"), v),
        (None, v),
        (v, None),
    ] {
        let with = |classification: &DaiDeviceClassification, version: Option<&str>| {
            DaiDeviceClassification {
                pack_version: version.map(|version| version.parse().unwrap()),
                ..classification.clone()
            }
        };
        let (before, after) = (with(&before, one), with(&after, two));
        assert_eq!(feed(false, &before, &after), EMPTY_FEED);
        assert_eq!(feed(true, &before, &after), expected);
    }
}

#[test]
fn a_retried_application_writes_each_change_once() {
    let (f, device) = with_device();
    observe(&f.store, &ssdp("media-medium"), m(1), NOON);
    f.clear_feed();
    let retries = Rc::new(Cell::new(0));
    let (store, counted) = (Rc::clone(&f.store), Rc::clone(&retries));
    set_before_apply_commit_hook(Box::new(move |_| {
        counted.set(counted.get() + 1);
        store
            .set_dai_device_states(
                CUSTOMER,
                &[device],
                Some(crate::DaiVerdict::Confirmed),
                None,
            )
            .unwrap();
    }));
    observe(&f.store, &ssdp("mobile-high"), m(2), NOON);
    assert_eq!(retries.get(), 1);
    assert_eq!(f.device(device).verdict, Verdict::Confirmed);
    assert_eq!(
        f.written(),
        [FeedChange::DeviceTypeChanged {
            device,
            before: DaiDeviceType::Media,
            after: DaiDeviceType::Mobile,
        }]
    );
}

// ---- What writes nothing ----

#[test]
fn operator_operations_and_retention_write_nothing() {
    let (f, device) = with_device();
    observe(&f.store, &ssdp("media-medium"), m(1), NOON);
    observe(&f.store, &ssdp("bsd-medium"), m(1), NOON);
    observe(&f.store, &service(53), m(1), NOON);
    observe(&f.store, &ack_at(m(1), "10.0.0.2", globex(2)), m(1), NOON);
    observe(&f.store, &print_class(globex(2)), m(1), NOON);
    let other = f.holder(globex(2));
    let before = (f.rows(FEED), f.rows(HEADS));
    let unchanged = |what: &str| {
        assert_eq!((f.rows(FEED), f.rows(HEADS)), before, "{what}");
    };
    let version = |device| f.device(device).version;

    let old = version(device);
    let set = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Server),
        os_family: Some(DaiOsFamily::Linux),
        add_roles: roles(&[DaiDeviceRole::IotCandidate]),
        ..DaiOperatorClassification::default()
    };
    f.set(device, &set).unwrap();
    assert_eq!(version(device), old + 1);
    unchanged("operator classification");
    f.set(device, &DaiOperatorClassification::default())
        .unwrap();
    f.dai()
        .remove_service(CUSTOMER, device, 53, 6, &NOW)
        .unwrap();
    assert_eq!(f.stored(device).unwrap().roles, []);
    unchanged("service removal");

    let imported = f.import_rows(&[row("asset", &[acme(9)])])[0];
    unchanged("import");
    f.dai()
        .merge_devices(
            CUSTOMER,
            device,
            &[other],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    assert_eq!(
        f.stored(device).unwrap().roles[0].role,
        DaiDeviceRole::Printer
    );
    unchanged("merge");
    let moved = DaiIdentifier::from(&id(globex(2)));
    let split = f
        .dai()
        .split_device(CUSTOMER, device, &[moved], &NOW)
        .unwrap();
    assert_eq!(f.stored(device).unwrap().roles, []);
    unchanged("split");
    assert!(f.devices().contains_key(&imported) && f.devices().contains_key(&split));

    // Retention deletes the inputs, and with them the type, the OS family
    // and the role; the feed's own rows are not old enough to go.
    let now = m(1) + 180 * DAY + 1;
    append(&f.dai(), CUSTOMER, now, &[created(uuid(1))]);
    let kept = f.feed_of(CUSTOMER).pop().unwrap();
    f.retention(now);
    assert!(f.stored(device).unwrap().device_type.value().is_none());
    assert_eq!(f.stored(split).unwrap().roles, []);
    assert_eq!(f.feed_of(CUSTOMER), [kept]);
}

#[test]
fn a_recompute_and_the_first_classification_after_a_pack_change_write_nothing() {
    let media_to_printer = |pack: &mut ClassificationPack| {
        feed_pack(pack);
        for rule in &mut pack.ssdp {
            if rule.pattern == "^media-medium$" {
                rule.result =
                    serde_json::from_value(serde_json::json!({"device_type": "printer"})).unwrap();
            }
        }
    };
    // By an observation, which also adds a role, and by the recompute.
    for recomputed in [false, true] {
        let (f, device) = with_device();
        observe(&f.store, &ssdp("media-medium"), m(1), NOON);
        assert_eq!(f.written(), EMPTY_FEED);
        apply_pack(&f.store, "20261219.1", media_to_printer);
        if recomputed {
            while !f.store.recompute_dai_customer(CUSTOMER, NOW).unwrap() {}
            assert_eq!(f.written(), EMPTY_FEED);
        } else {
            assert_eq!(f.writes(&service(53), m(2)), EMPTY_FEED);
        }
        let stored = f.stored(device).unwrap();
        assert_eq!(stored.device_type.value(), Some(&DaiDeviceType::Printer));
        assert_eq!(stored.pack_version, Some("20261219.1".parse().unwrap()));
        // The next change is the observation's own. A new device is new
        // whatever the pack.
        assert_eq!(
            f.writes(&ssdp("mobile-high"), m(3)),
            [FeedChange::DeviceTypeChanged {
                device,
                before: DaiDeviceType::Printer,
                after: DaiDeviceType::Mobile,
            }]
        );
    }

    // The first pack ever applied, and a device never computed.
    let f = setup();
    enable_at(&f, NOON - 30 * DAY);
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    let device = f.holder(acme(1));
    assert_eq!(f.written(), [created(device)]);
    apply_pack(&f.store, "20261218.1", feed_pack);
    assert_eq!(f.writes(&service(53), m(1)), EMPTY_FEED);
    assert_eq!(f.stored(device).unwrap().roles.len(), 1);
    let dai = f.dai();
    dai.delete_prefix(&dai.classifications, &customer_key(CUSTOMER))
        .unwrap();
    assert_eq!(f.stored(device), None);
    assert_eq!(f.writes(&service(5353), m(2)), EMPTY_FEED);
    assert_eq!(f.stored(device).unwrap().roles.len(), 1);
}

#[test]
fn a_binding_replay_writes_nothing() {
    use review_protocol::types::DaiAcctStatus;

    use super::super::radius_tests::radius;

    let f = learned();
    // The RADIUS record creates a device; retention makes it not seen, and
    // the replay a late ACK at its address causes returns it to active with
    // an entry whose source is the RADIUS observation kind.
    let session = radius(m(1), DaiAcctStatus::Start, Some(ADDR));
    observe(&f.store, &session, m(1), NOON);
    let mac = [0, 0, 0, 0, 0, 9];
    let device = f.holder(mac);
    assert_eq!(f.written(), [created(device)]);
    f.retention(m(1) + 100 * DAY);
    assert_eq!(f.device(device).activity, Activity::NotSeen);
    let entries = f.changes(device).len();

    let changes = f.writes(&ack(m(0), acme(1)), m(0));
    assert_eq!(changes, [created(f.holder(acme(1)))]);
    assert_eq!(f.device(device).activity, Activity::Active);
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!(f.changes(device).len(), entries + 1);
    assert_eq!(
        entry.source,
        ChangeSource::Observation(kind_number(Kind::RadiusSession))
    );
}

#[test]
fn the_learning_period_ends_7_days_after_the_last_enabling() {
    let f = learned();
    let enabled = NOON - 30 * DAY;
    enable_at(&f, enabled);
    let end = enabled + LEARNING;
    // One nanosecond before its end and at it, whenever they are applied.
    assert_eq!(f.writes(&ack(end - 1, acme(1)), end - 1), EMPTY_FEED);
    assert_eq!(
        f.writes(&ack_at(end, "10.0.0.2", acme(2)), end),
        [created(f.holder(acme(2)))]
    );
    // An observation older than the enabling.
    let old = enabled - DAY;
    assert_eq!(f.writes(&ack_at(old, "10.0.0.3", acme(3)), old), EMPTY_FEED);
    assert_eq!(f.devices().len(), 3);

    // Neither a site, nor a sensor in it, nor an observation kind starts
    // another one.
    f.store
        .create_dai_site(CUSTOMER, "east", &[B.to_string()], &[])
        .unwrap();
    f.update_settings(|update| update.observation_kinds.push(Kind::SynFingerprint));
    assert_eq!(f.writes(&ack_at(m(1), "10.0.0.4", acme(4)), m(1)).len(), 1);

    // Turning identification off and on does, for every kind of change.
    enable_at(&f, m(2));
    for body in [
        ack_at(m(3), "10.0.0.5", acme(5)),
        ack(m(3), acme(1)),
        ssdp("media-medium"),
        ssdp("bsd-medium"),
        ssdp("mobile-high"),
        ssdp("macos-high"),
        service(53),
    ] {
        assert_eq!(f.writes(&body, m(4)), EMPTY_FEED, "{body:?}");
    }
    let stored = f.stored(f.holder(acme(1))).unwrap();
    assert_eq!(stored.device_type.value(), Some(&DaiDeviceType::Mobile));
    let end = m(2) + LEARNING;
    assert_eq!(
        f.writes(&ack_at(end - 1, "10.0.0.6", acme(6)), end - 1),
        EMPTY_FEED
    );
    assert_eq!(
        f.writes(&ack_at(end, "10.0.0.7", acme(7)), end),
        [created(f.holder(acme(7)))]
    );
}

#[test]
fn a_customer_never_enabled_gets_no_change() {
    let f = setup();
    f.store.ensure_default_site(OTHER).unwrap();
    enqueue_in(&f.dai(), D, NOON, &ack(m(0), acme(1)), m(0), m(0));
    f.apply(D, NOON);
    assert_eq!(
        f.rows_of(super::super::super::super::DAI_DEVICES, OTHER)
            .len(),
        1
    );
    assert_eq!(f.feed_of(OTHER), []);
    assert_eq!(f.head(OTHER), None);
}

// ---- Reads ----

/// Returns a stored change of each variant, in their order, and the change a read returns for it.
fn each_kind() -> Vec<(FeedChange, DaiFeedChange, DaiFeedChangeKind)> {
    use DaiFeedChange as Read;
    use DaiFeedChangeKind as K;
    use FeedChange as Stored;
    let (d, e, a) = (uuid(1), uuid(2), uuid(3));
    let (added, removed) = (
        roles(&[DaiDeviceRole::DnsServer, DaiDeviceRole::SharedIpOwner]),
        roles(&[DaiDeviceRole::Printer]),
    );
    macro_rules! both {
        ($kind:ident { $($field:ident: $stored:expr => $read:expr),* }) => {
            (Stored::$kind { $($field: $stored),* }, Read::$kind { $($field: $read),* }, K::$kind)
        };
    }
    let site = || "abcd1234".to_string();
    vec![
        both!(NewDevice { device: d => bare(d) }),
        both!(DeviceTypeChanged {
            device: d => bare(d),
            before: DaiDeviceType::Workstation => DaiDeviceType::Workstation,
            after: DaiDeviceType::Voip => DaiDeviceType::Voip
        }),
        both!(OsChanged {
            device: d => bare(d),
            before: DaiOsFamily::Windows => DaiOsFamily::Windows,
            after: DaiOsFamily::Embedded => DaiOsFamily::Embedded
        }),
        both!(RolesChanged {
            device: d => bare(d),
            added: added.clone() => added,
            removed: removed.clone() => removed
        }),
        (
            Stored::ServiceNew {
                device: d,
                port: 443,
                protocol: 6,
            },
            Read::ServiceNew {
                device: bare(d),
                port: 443,
                protocol: 6,
                covered_by_detection: false,
            },
            K::ServiceNew,
        ),
        both!(SoftwareVersionNew {
            device: d => bare(d),
            product: "openssh".to_string() => "openssh".to_string(),
            version: "9.6p1".to_string() => "9.6p1".to_string()
        }),
        both!(AccountFirstDevice { account: a => nameless(a), device: d => bare(d) }),
        both!(PrivilegedAccountFirstDevice { account: a => nameless(a), device: d => bare(d) }),
        both!(ConflictOpened {
            conflict: uuid(4) => uuid(4),
            identifier_kind: IdentifierKind::MachineAccount => DaiIdentifierKind::MachineAccount,
            devices: BTreeSet::from([e, d]) => vec![bare(d), bare(e)]
        }),
        both!(CheckMatched {
            check: DaiDeviceCheck::MobileInServerRange => DaiDeviceCheck::MobileInServerRange,
            device: d => bare(d)
        }),
        both!(CoverageLow { site: site() => site(), percent: 0 => 0, threshold: 80 => 80 }),
        both!(CoverageRecovered { site: site() => site(), percent: 100 => 100, threshold: 80 => 80 }),
        (
            Stored::AccountCheckMatched {
                check: DaiDeviceCheck::PrivilegedGroupAdded,
                group: "S-1-5-32-544".to_string(),
                account: Some(a),
            },
            Read::AccountCheckMatched {
                check: DaiDeviceCheck::PrivilegedGroupAdded,
                group: "S-1-5-32-544".to_string(),
                account: Some(nameless(a)),
            },
            K::CheckMatched,
        ),
        both!(ObservationsLeftOut {
            sensor: A.to_string() => A.to_string(),
            kind: 31 => Kind::Dhcpv6Lease,
            slot_start: m(-5) => m(-5),
            left_out: 300 => 300
        }),
    ]
}

#[test]
fn every_kind_is_read_back_as_stored() {
    let f = setup();
    let all = each_kind();
    assert_eq!(all.len(), 14);
    let stored: Vec<FeedChange> = all.iter().map(|(stored, ..)| stored.clone()).collect();
    let dai = f.dai();
    dai.write(|txn| dai.append_changes(txn, CUSTOMER, NOON, m(-5), stored.clone()))
        .unwrap();
    assert_eq!(f.written(), stored);

    let page = f.page(&request(OLDEST, None, 500));
    assert_eq!(
        (page.next_number, page.last_number),
        (None, f.head(CUSTOMER).unwrap())
    );
    assert_eq!(page.changes.len(), 14);
    for (index, (entry, (_, read, _))) in (0..).zip(page.changes.iter().zip(&all)) {
        assert_eq!(entry.number, micros(NOON) + index);
        assert_eq!((entry.recorded_at, entry.observed_at), (NOON, m(-5)));
        assert_eq!(entry.change, *read);
    }
    // Each kind selects its own, and that of the checks both of its changes.
    let mut kinds = HashSet::new();
    for (.., kind) in &all {
        kinds.insert(*kind);
        let mut one = request(OLDEST, None, 500);
        one.kinds = Some(vec![*kind]);
        let own: Vec<u64> = (micros(NOON)..)
            .zip(&all)
            .filter(|(_, (.., other))| other == kind)
            .map(|(number, _)| number)
            .collect();
        assert_eq!(numbers(&f.page(&one)), own, "{kind:?}");
        let expected = if *kind == DaiFeedChangeKind::CheckMatched {
            2
        } else {
            1
        };
        assert_eq!(own.len(), expected, "{kind:?}");
    }
    assert_eq!(kinds.len(), 13);

    // The position of a variant is what a row holds: moving one would make
    // the stored rows another kind.
    for (index, (stored, ..)) in (0_u8..).zip(&all) {
        let bytes = super::super::super::super::serialize(stored).unwrap();
        assert_eq!(bytes[0], index, "{stored:?}");
    }
    for (index, check) in (0_u8..).zip([
        DaiDeviceCheck::EolOs,
        DaiDeviceCheck::EndpointMissing,
        DaiDeviceCheck::CriticalWithoutOwner,
        DaiDeviceCheck::MobileInServerRange,
        DaiDeviceCheck::PrivilegedGroupAdded,
    ]) {
        let bytes = super::super::super::super::serialize(&check).unwrap();
        assert_eq!(bytes[0], index, "{check:?}");
    }
}

#[test]
fn pages_return_every_matching_change_once_in_either_order() {
    let f = setup();
    let dai = f.dai();
    // Recorded times that go up and down, and a kind every third.
    let service = |n| FeedChange::ServiceNew {
        device: uuid(1),
        port: n,
        protocol: 6,
    };
    let recorded = |n: u16| m(i64::from(n * 7 % 10));
    for n in 0..20 {
        let change = if n % 3 == 0 {
            created(uuid(1))
        } else {
            service(n)
        };
        append(&dai, CUSTOMER, recorded(n), &[change]);
    }
    append(&dai, OTHER, m(100), &[created(uuid(1))]);
    let stored = f.feed_of(CUSTOMER);
    assert_eq!(stored.len(), 20);
    let kinds = [
        None,
        Some(vec![DaiFeedChangeKind::NewDevice]),
        Some(vec![
            DaiFeedChangeKind::ServiceNew,
            DaiFeedChangeKind::OsChanged,
        ]),
        Some(vec![DaiFeedChangeKind::OsChanged]),
        Some(Vec::new()),
    ];
    let ranges = [
        None,
        // Both ends are included.
        Some(DaiTimeRange {
            from: m(3),
            to: m(6),
        }),
        Some(DaiTimeRange {
            from: m(3) + 1,
            to: m(6) - 1,
        }),
        Some(DaiTimeRange {
            from: m(6),
            to: m(3),
        }),
    ];
    for kinds in &kinds {
        for recorded in ranges {
            let mut expected: Vec<u64> = stored
                .iter()
                .filter(|(_, row)| {
                    recorded.is_none_or(|r| r.from <= row.recorded_at && row.recorded_at <= r.to)
                        && kinds.as_ref().is_none_or(|kinds| {
                            kinds.contains(&match row.change {
                                FeedChange::NewDevice { .. } => DaiFeedChangeKind::NewDevice,
                                _ => DaiFeedChangeKind::ServiceNew,
                            })
                        })
                })
                .map(|(number, _)| *number)
                .collect();
            for order in [OLDEST, NEWEST] {
                for limit in [1, 3, 20, 500] {
                    let all = DaiFeedRequest {
                        kinds: kinds.clone(),
                        recorded,
                        ..request(order, None, limit)
                    };
                    assert_eq!(f.read_all(&all), expected, "{all:?}");
                }
                expected.reverse();
            }
        }
    }
    let narrow = |range: usize| {
        let mut one = request(OLDEST, None, 500);
        one.recorded = ranges[range];
        f.page(&one).changes.len()
    };
    assert_eq!((narrow(1), narrow(2), narrow(3)), (8, 4, 0));
}

#[test]
fn a_page_starts_after_the_given_number_and_ends_without_a_next_one() {
    let f = setup();
    let dai = f.dai();
    let three = [created(uuid(1)), created(uuid(2)), created(uuid(3))];
    append(&dai, CUSTOMER, NOON, &three);
    let n = micros(NOON);
    let read = |order, from, limit| {
        let page = f.page(&request(order, from, limit));
        assert_eq!(page.last_number, n + 2);
        (numbers(&page), page.next_number)
    };
    assert_eq!(read(OLDEST, None, 2), (vec![n, n + 1], Some(n + 1)));
    assert_eq!(read(OLDEST, Some(n + 1), 2), (vec![n + 2], None));
    assert_eq!(read(OLDEST, None, 3), (vec![n, n + 1, n + 2], None));
    assert_eq!(read(OLDEST, Some(n + 2), 3), (vec![], None));
    assert_eq!(read(OLDEST, Some(0), 1), (vec![n], Some(n)));
    assert_eq!(read(OLDEST, Some(u64::MAX), 1), (vec![], None));
    assert_eq!(read(NEWEST, None, 2), (vec![n + 2, n + 1], Some(n + 1)));
    assert_eq!(read(NEWEST, Some(n + 1), 2), (vec![n], None));
    assert_eq!(read(NEWEST, Some(n), 2), (vec![], None));
    assert_eq!(read(NEWEST, Some(u64::MAX), 1), (vec![n + 2], Some(n + 2)));
    assert_eq!(read(NEWEST, Some(0), 1), (vec![], None));

    // The next number is that of the last row examined, here past the match.
    let mut first = request(OLDEST, None, 1);
    first.recorded = Some(DaiTimeRange {
        from: m(1),
        to: m(1),
    });
    append(&dai, CUSTOMER, m(1), &three[..1]);
    append(&dai, CUSTOMER, m(2), &three[..1]);
    let page = f.page(&first);
    assert_eq!(numbers(&page), [micros(m(1))]);
    assert_eq!(page.next_number, Some(micros(m(1))));
    first.from = page.next_number;
    let page = f.page(&first);
    assert_eq!((numbers(&page), page.next_number), (vec![], None));
}

#[test]
fn a_limit_outside_1_to_500_is_refused() {
    let f = setup();
    let changes: Vec<FeedChange> = (0..501).map(|_| created(uuid(1))).collect();
    append(&f.dai(), CUSTOMER, NOON, &changes);
    for limit in [0, 501, usize::MAX] {
        let refused = f
            .store
            .dai_change_feed(CUSTOMER, &request(OLDEST, None, limit), NOW)
            .unwrap_err();
        assert_eq!(
            refused.downcast_ref::<DaiFeedError>(),
            Some(&DaiFeedError::InvalidLimit { limit })
        );
    }
    for limit in [1, 500] {
        let page = f.page(&request(OLDEST, None, limit));
        assert_eq!(page.changes.len(), limit);
        assert_eq!(page.next_number, page.changes.last().map(|c| c.number));
    }
}

#[test]
fn a_read_stops_after_the_rows_it_may_examine() {
    let f = setup();
    let dai = f.dai();
    let max = DAI_CHANGE_FEED_MAX_EXAMINED;
    assert_eq!(max, 10_000);
    // A match at each end of one row more than a read examines.
    let mut changes = vec![created(uuid(1)); max + 1];
    let rare = FeedChange::CheckMatched {
        check: DaiDeviceCheck::EolOs,
        device: uuid(1),
    };
    changes[0] = rare.clone();
    changes[max] = rare;
    append(&dai, CUSTOMER, NOON, &changes);
    let first = micros(NOON);
    let last = first + u64::try_from(max).unwrap();
    let mut rare = request(OLDEST, None, 500);
    rare.kinds = Some(vec![DaiFeedChangeKind::CheckMatched]);
    let page = f.page(&rare);
    assert_eq!(
        (numbers(&page), page.next_number),
        (vec![first], Some(last - 1))
    );
    rare.from = page.next_number;
    let page = f.page(&rare);
    assert_eq!((numbers(&page), page.next_number), (vec![last], None));

    // Exactly as many rows as it examines: nothing lies beyond.
    rare.from = Some(first);
    let page = f.page(&rare);
    assert_eq!((numbers(&page), page.next_number), (vec![last], None));
    // A page with no change can have a next number.
    rare.from = None;
    rare.kinds = Some(vec![DaiFeedChangeKind::OsChanged]);
    rare.order = NEWEST;
    let page = f.page(&rare);
    assert_eq!(
        (numbers(&page), page.next_number),
        (vec![], Some(first + 1))
    );
}

#[test]
fn an_empty_feed_has_the_last_number_it_gave() {
    let f = setup();
    for order in [OLDEST, NEWEST] {
        for from in [None, Some(5)] {
            assert_eq!(
                f.page(&request(order, from, 1)),
                DaiFeedPage {
                    changes: Vec::new(),
                    next_number: None,
                    last_number: 0,
                }
            );
        }
    }
    append(&f.dai(), CUSTOMER, NOON, &[created(uuid(1))]);
    f.retention(NOON + 180 * DAY + 1);
    assert_eq!(f.count(FEED), 0);
    let page = f.page(&request(OLDEST, None, 1));
    assert_eq!(page.last_number, micros(NOON));
    assert_eq!((page.changes, page.next_number), (Vec::new(), None));
}

#[test]
fn a_change_has_its_devices_as_they_are_now() {
    let f = learned();
    let named = |addr: &'static str, n: u8, hostname| {
        let lease = Lease {
            chaddr: acme(n).to_vec(),
            hostname,
            secs: Some(100 * 86_400),
            ..Lease::ack(m(0), addr, 0)
        };
        f.applied(A, &lease);
        f.holder(acme(n))
    };
    let first = named("10.0.0.1", 1, Some("one"));
    let second = named("10.0.0.2", 2, None);
    let third = named("10.0.0.3", 3, Some("three"));
    // Bound at a second address, and no longer at a third.
    named("10.0.0.11", 1, None);
    named("10.0.0.12", 1, None);
    let taken = Lease {
        secs: Some(100 * 86_400),
        ..Lease::ack(m(1), "10.0.0.12", 7)
    };
    f.applied(A, &taken);
    f.clear_feed();
    let gone = uuid(9);
    let conflict = FeedChange::ConflictOpened {
        conflict: uuid(4),
        identifier_kind: IdentifierKind::Mac,
        devices: BTreeSet::from([first, second, third, gone]),
    };
    let changes = [first, second, third, gone].map(created);
    append(&f.dai(), CUSTOMER, NOON, &changes);
    append(&f.dai(), CUSTOMER, NOON, &[conflict]);

    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let current = |addrs: &[&str]| -> Vec<DaiCurrentIp> {
        addrs
            .iter()
            .map(|addr| DaiCurrentIp {
                site: site.clone(),
                ip: ip(addr),
                start: m(0),
            })
            .collect()
    };
    let device = |device, name: Option<&str>, addrs: &[&str]| DaiFeedDevice {
        device,
        representative_name: name.map(ToString::to_string),
        current_ips: current(addrs),
    };
    let one = device(first, Some("one"), &["10.0.0.1", "10.0.0.11"]);
    let two = device(second, None, &["10.0.0.2"]);
    let three = device(third, Some("three"), &["10.0.0.3"]);
    let read = |now| -> (Vec<DaiFeedDevice>, HashSet<Uuid>) {
        let request = request(OLDEST, None, 500);
        let page = f.store.dai_change_feed(CUSTOMER, &request, now).unwrap();
        let mut devices = Vec::new();
        let mut of_conflict = Vec::new();
        for entry in page.changes {
            match entry.change {
                DaiFeedChange::NewDevice { device } => devices.push(device),
                DaiFeedChange::ConflictOpened { devices, .. } => of_conflict = devices,
                other => panic!("{other:?}"),
            }
        }
        for device in &of_conflict {
            assert!(devices.contains(device));
        }
        let ids: HashSet<Uuid> = of_conflict.iter().map(|device| device.device).collect();
        assert_eq!(ids.len(), of_conflict.len());
        (devices, ids)
    };
    let (devices, of_conflict) = read(NOW);
    assert_eq!(devices, [one, two.clone(), three.clone(), bare(gone)]);
    assert_eq!(of_conflict, HashSet::from([first, second, third, gone]));
    // The addresses are those the device list gives at that time.
    for now in [m(0) + 1, NOW, NOW + 300 * DAY] {
        let ids = [first, second, third];
        let listed = f.store.dai_devices_by_id(CUSTOMER, &ids, now).unwrap();
        for ((_, row), device) in listed.into_iter().zip(read(now).0) {
            assert_eq!(row.unwrap().current_ips, device.current_ips);
        }
    }

    // Merged, the first is the second, which has what both had.
    f.dai()
        .merge_devices(
            CUSTOMER,
            second,
            &[first],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    let merged = device(second, Some("one"), &["10.0.0.1", "10.0.0.2", "10.0.0.11"]);
    let (devices, of_conflict) = read(NOW);
    assert_eq!(devices, [merged.clone(), merged, three, bare(gone)]);
    assert_eq!(of_conflict, HashSet::from([second, third, gone]));
}

#[test]
fn a_page_comes_from_one_snapshot() {
    let (f, device) = with_device();
    append(&f.dai(), CUSTOMER, NOON + 1_000, &[created(device)]);
    let before = f.page(&request(OLDEST, None, 500));
    assert_eq!(before.changes.len(), 1);
    set_after_read_snapshot_hook(Box::new(move |db| {
        let dai = open_dai(db);
        append(&dai, CUSTOMER, NOW, &[created(device)]);
        dai.write(|txn| {
            let mut edits = super::super::super::device::DeviceEdits::default();
            edits
                .existing(&dai, txn, CUSTOMER, device)?
                .set_operator_name(Some("renamed"), NOW);
            let classifier = super::super::super::classify::Classifier::new(NOW);
            edits.flush(
                &dai,
                txn,
                CUSTOMER,
                ChangeSource::Operator,
                NOW,
                &classifier,
            )
        })
        .unwrap();
    }));
    assert_eq!(f.page(&request(OLDEST, None, 500)), before);
    let after = f.page(&request(OLDEST, None, 500));
    assert_eq!(after.changes.len(), 2);
    assert_eq!(after.last_number, micros(NOW));
    let DaiFeedChange::NewDevice { device } = &after.changes[0].change else {
        panic!("{after:?}");
    };
    assert_eq!(device.representative_name.as_deref(), Some("renamed"));
}

// ---- Retention and deletion ----

#[test]
fn retention_deletes_by_the_recorded_time_and_keeps_the_last_number() {
    let f = setup();
    let dai = f.dai();
    let put = |recorded: i64, observed: i64, n: u8| {
        dai.write(|txn| {
            dai.append_changes(txn, CUSTOMER, recorded, observed, vec![created(uuid(n))])
        })
        .unwrap();
    };
    let now = NOON + 180 * DAY;
    // One recorded long ago and observed "later", one exactly 180 days old,
    // and one recorded now whose observation is older than all.
    put(NOON - 1, now, 1);
    put(NOON, NOON, 2);
    put(now, NOON - 300 * DAY, 3);
    f.retention(now);
    assert_eq!(f.written(), [created(uuid(2)), created(uuid(3))]);
    f.retention(now + 1);
    assert_eq!(f.written(), [created(uuid(3))]);
    let last = f.head(CUSTOMER).unwrap();
    f.retention(now + 180 * DAY + 1);
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(f.head(CUSTOMER), Some(last));
    // The next number is above it, though the clock went back.
    put(NOON, NOON, 4);
    assert_eq!(f.feed_of(CUSTOMER)[0].0, last + 1);
}

#[test]
fn a_customer_deletion_deletes_its_feed_only() {
    let f = setup();
    for customer in [CUSTOMER, OTHER, 0x0100, u32::MAX] {
        append(
            &f.dai(),
            customer,
            NOON,
            &[created(uuid(1)), created(uuid(2))],
        );
    }
    let others = |family| -> Vec<RawRow> {
        let mut rows = f.rows(family);
        rows.retain(|(key, _)| !key.starts_with(&customer_key(CUSTOMER)));
        rows
    };
    let before = (others(FEED), others(HEADS));
    assert_eq!((before.0.len(), before.1.len()), (6, 3));
    // The newest number of a customer has the greatest key of its rows.
    assert_eq!(before.0[5].0.as_ref(), feed_key(u32::MAX, micros(NOON) + 1));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!((f.rows(FEED), f.rows(HEADS)), before);
    let page = f.page(&request(OLDEST, None, 1));
    assert_eq!(page.last_number, 0);
    let max = f
        .store
        .dai_change_feed(u32::MAX, &request(NEWEST, None, 500), NOW)
        .unwrap();
    assert_eq!(max.changes.len(), 2);
}
