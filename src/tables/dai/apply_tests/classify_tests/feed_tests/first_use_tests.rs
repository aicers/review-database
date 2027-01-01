//! Tests of the changes written for new services, new versions of SSH server
//! software and accounts' first use of a device, and of the table of the
//! devices each account used.

use review_protocol::types::{DaiAccountSource, DaiAcctStatus};

use super::super::super::{
    super::{
        account::{AccountRow, decode_account_key, set_accounts_scanned_hook},
        account_device::{
            AccountDeviceRow, account_device_key, decode_account_device_key,
            set_account_devices_scanned_hook,
        },
        netbios::set_netbios_replaced_hook,
    },
    radius_tests::radius,
};
use super::*;
use crate::{
    DaiDeviceContextEdit, DaiNetbiosRealm, PackNormalizeKind, PackNormalizeRow, PackSshRule,
};

const ACCOUNT_DEVICES: &str = super::super::super::super::super::DAI_ACCOUNT_DEVICES;
const ACCOUNTS: &str = super::super::super::super::super::DAI_ACCOUNTS;
/// The realm of the accounts of the O4s of these tests.
const REALM_NAME: &str = "CORP.LOCAL";
/// The server of the logons of these tests.
const KDC: &str = "10.0.0.250";
/// A second address, of the second device of these tests.
const ADDR2: &str = "10.0.0.2";
/// The MAC address of the RADIUS sessions of [`radius`].
const RADIUS_MAC: [u8; 6] = [0, 0, 0, 0, 0, 9];
/// The end of the learning period of a device created at `m(0)`, and of an
/// account first seen then.
const END: i64 = NOON + LEARNING;
/// The time retention runs at in the race tests: the logons and the account
/// evidence of [`END`] are over 180 days old then.
const LATE: i64 = END + 182 * DAY;

/// Changes `pack` as [`feed_pack`] does, and so that an SSH banner naming
/// `alpha_<version>` or `beta_<version>` gives that product, two rules giving
/// `alpha`.
fn software_pack(pack: &mut ClassificationPack) {
    feed_pack(pack);
    for (id, product) in [("a1", "alpha"), ("a2", "alpha"), ("b1", "beta")] {
        pack.ssh.push(PackSshRule {
            id: format!("test-{id}"),
            pattern: format!("{product}_([0-9.]+)"),
            result: None,
            product: Some(product.to_string()),
            version_group: Some(1),
            grade: DaiConfidence::Medium,
        });
    }
    for product in ["alpha", "beta"] {
        pack.normalize.push(PackNormalizeRow {
            kind: PackNormalizeKind::Product,
            value: product.to_string(),
            family: None,
            os_name: None,
            display: None,
        });
    }
}

/// Returns a fixture as [`with_device`] with [`software_pack`] applied.
fn with_software() -> (Fixture, Uuid) {
    let (f, device) = with_device();
    apply_pack(&f.store, "20261219.1", software_pack);
    (f, device)
}

fn service_new(device: Uuid, port: u16, protocol: u8) -> FeedChange {
    FeedChange::ServiceNew {
        device,
        port,
        protocol,
    }
}

fn version_new(device: Uuid, product: &str, version: &str) -> FeedChange {
    FeedChange::SoftwareVersionNew {
        device,
        product: product.to_string(),
        version: version.to_string(),
    }
}

fn first_use(account: Uuid, device: Uuid) -> FeedChange {
    FeedChange::AccountFirstDevice { account, device }
}

fn privileged_use(account: Uuid, device: Uuid) -> FeedChange {
    FeedChange::PrivilegedAccountFirstDevice { account, device }
}

fn ssh(text: &str) -> Body {
    software(ADDR, text)
}

/// Returns an O4 of `user` from `client`, accepted or not.
fn o4(client: &str, user: &str, is_accepted: bool) -> Body {
    let mut body = krb(client, REALM_NAME, user, 11, 0);
    if let Body::Kerberos {
        accepted,
        msg_type,
        error_code,
        ..
    } = &mut body
        && !is_accepted
    {
        *accepted = false;
        *msg_type = 30;
        *error_code = Some(24);
    }
    body
}

/// Returns an O5 of `CORP\<user>` from `client`, successful or not.
fn o5(client: &str, user: &str, is_success: bool) -> Body {
    Body::Ntlm {
        ip: ip(client),
        workstation: "WS".to_string(),
        user: user.to_string(),
        domain: "CORP".to_string(),
        success: is_success,
        server_ip: ip(KDC),
    }
}

/// Returns the O27 of `user` at [`radius`]'s device, of the session named
/// after the user.
fn session(user: &str, time: i64, status: DaiAcctStatus, addr: Option<&str>) -> Body {
    let mut body = radius(time, status, addr);
    if let Body::RadiusSession {
        user: stored,
        session_id,
        ..
    } = &mut body
    {
        *stored = user.to_string();
        *session_id = user.to_string();
    }
    body
}

/// Queues and applies, in a transaction of its own on `db`, `body` seen at
/// `time` by sensor [`B`].
fn observe_in(db: &rocksdb::OptimisticTransactionDB, body: &Body, time: i64) {
    let dai = open_dai(db);
    let slot = slot_floor(time).unwrap();
    enqueue_in(&dai, B, slot, body, time, time);
    dai.apply_slot(B, slot, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
        .unwrap();
}

fn corp_mapping() -> DaiNetbiosRealm {
    DaiNetbiosRealm {
        domain: "CORP".to_string(),
        realm: REALM_NAME.to_string(),
    }
}

impl Fixture {
    /// Returns [`CUSTOMER`]'s `dai account devices` rows: (account, device)
    /// to the first and last time.
    fn uses(&self) -> BTreeMap<(Uuid, Uuid), (i64, i64)> {
        self.rows_of(ACCOUNT_DEVICES, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (_, account, device) = decode_account_device_key(&key).unwrap();
                let row: AccountDeviceRow =
                    super::super::super::super::super::deserialize(&value).unwrap();
                ((account, device), (row.first, row.last))
            })
            .collect()
    }

    /// Returns the id of [`CUSTOMER`]'s account named `name`, if it exists.
    fn find_account(&self, name: &str) -> Option<Uuid> {
        self.rows_of(ACCOUNTS, CUSTOMER)
            .into_iter()
            .find_map(|(key, value)| {
                let row: AccountRow =
                    super::super::super::super::super::deserialize(&value).unwrap();
                (row.name == name).then(|| decode_account_key(&key).unwrap().1)
            })
    }

    fn account_id(&self, name: &str) -> Uuid {
        self.find_account(name).expect("the account exists")
    }

    /// Creates the account of each of `users` by an O4 at `m(0)` from an
    /// address no device is bound to, so that [`END`] is the end of its
    /// learning period, and returns their ids.
    fn known<const N: usize>(&self, users: [&str; N]) -> [Uuid; N] {
        let ids = users.map(|user| {
            observe(&self.store, &o4("10.0.0.99", user, true), m(0), NOON);
            self.account_id(&format!("{}@{REALM_NAME}", user.to_uppercase()))
        });
        assert_eq!(self.uses(), BTreeMap::new());
        ids
    }

    /// Creates the account of `CORP\<user>` as [`Fixture::known`] does.
    fn known_in_domain(&self, user: &str) -> Uuid {
        self.create_account_of("CORP", user, m(0));
        observe(&self.store, &o5("10.0.0.99", user, true), m(0), NOON);
        self.account_id(&format!("CORP\\{}", user.to_uppercase()))
    }

    /// Creates a second device, holding [`globex`]`(2)` at [`ADDR2`].
    fn second_device(&self) -> Uuid {
        observe(&self.store, &ack_at(m(0), ADDR2, globex(2)), m(0), NOON);
        self.holder(globex(2))
    }

    fn merge_into(&self, survivor: Uuid, other: Uuid) {
        self.dai()
            .merge_devices(
                CUSTOMER,
                survivor,
                &[other],
                &DaiDeviceContextEdit::default(),
                &NOW,
            )
            .unwrap();
    }

    fn split_off(&self, device: Uuid, mac: [u8; 6]) -> Uuid {
        let moved = DaiIdentifier::from(&id(mac));
        self.dai()
            .split_device(CUSTOMER, device, &[moved], &NOW)
            .unwrap()
    }

    /// Maps the domain `CORP` to [`REALM_NAME`], which merges the accounts
    /// of both.
    fn map_corp(&self) {
        self.dai()
            .replace_netbios_realms(CUSTOMER, 0, &[corp_mapping()], NOW)
            .unwrap();
    }

    /// Writes a use of `device` by `account`, as an observation would.
    fn put_use(&self, account: Uuid, device: Uuid, first: i64, last: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            dai.record_account_device(txn, CUSTOMER, account, device, (first, last))
                .map(drop)
        })
        .unwrap();
    }
}

// ---- Services ----

#[test]
fn a_service_is_new_once_per_device_port_and_protocol() {
    let (f, device) = with_device();
    let udp = Body::Service {
        server_ip: ip(ADDR),
        port: 22,
        proto: 17,
        external_client: false,
    };
    assert_eq!(f.writes(&service(22), END), [service_new(device, 22, 6)]);
    let (_, row) = f.feed_of(CUSTOMER).remove(0);
    assert_eq!((row.recorded_at, row.observed_at), (NOON, END));
    assert_eq!(f.writes(&service(22), END + 1), EMPTY_FEED);
    assert_eq!(f.writes(&service(22), END - DAY), EMPTY_FEED);
    assert_eq!(f.writes(&udp, END + 1), [service_new(device, 22, 17)]);
    // One an operator marked as removed keeps its row.
    f.dai()
        .remove_service(CUSTOMER, device, 22, 6, &NOW)
        .unwrap();
    assert_eq!(f.writes(&service(22), END + 2), EMPTY_FEED);
    // The same port of another device.
    let other = f.second_device();
    let body = Body::Service {
        server_ip: ip(ADDR2),
        port: 22,
        proto: 6,
        external_client: false,
    };
    assert_eq!(f.writes(&body, END), [service_new(other, 22, 6)]);
}

#[test]
fn a_service_and_a_banner_retention_deleted_are_new_again() {
    let (f, device) = with_device();
    let ubuntu = version_new(device, "openssh", "9.6p1");
    assert_eq!(f.writes(&service(22), END), [service_new(device, 22, 6)]);
    assert_eq!(f.writes(&ssh(UBUNTU), END), from_ref(&ubuntu));
    // The device is seen all along, but neither of them for 180 days.
    let later = END + 181 * DAY;
    for time in [END + 90 * DAY, later - 1] {
        observe(&f.store, &ack(time, acme(1)), time, NOON);
    }
    f.retention(later);
    assert_eq!(f.count(super::super::super::super::super::DAI_SERVICES), 0);
    assert_eq!(f.software_of(CUSTOMER), []);
    assert_eq!(f.holder(acme(1)), device);
    assert_eq!(f.writes(&service(22), later), [service_new(device, 22, 6)]);
    assert_eq!(f.writes(&ssh(UBUNTU), later), [ubuntu]);
}

// ---- Software ----

#[test]
fn a_banner_reports_each_product_and_version_no_other_banner_gives() {
    let (f, device) = with_software();
    let ubuntu = version_new(device, "openssh", "9.6p1");
    assert_eq!(f.writes(&ssh(UBUNTU), END), [ubuntu]);
    assert_eq!(f.writes(&ssh(UBUNTU), END + 1), EMPTY_FEED);
    // The same product and version, then another version.
    let same = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-4";
    assert_eq!(f.writes(&ssh(same), END), EMPTY_FEED);
    assert_eq!(
        f.writes(&ssh("SSH-2.0-OpenSSH_9.7p1 Ubuntu-1"), END),
        [version_new(device, "openssh", "9.7p1")]
    );
    // Two pairs, of which two rules give the first.
    assert_eq!(
        f.writes(&ssh("SSH-2.0-alpha_1.0 beta_2.0"), END),
        [
            version_new(device, "alpha", "1.0"),
            version_new(device, "beta", "2.0"),
        ]
    );
    // Two pairs, one of them known.
    assert_eq!(
        f.writes(&ssh("SSH-2.0-alpha_1.0 beta_3.0"), END),
        [version_new(device, "beta", "3.0")]
    );
    // No version, and no product.
    assert_eq!(f.writes(&ssh("SSH-2.0-dropbear_2022.83"), END), EMPTY_FEED);
    assert_eq!(f.writes(&ssh("SSH-2.0-unknown"), END), EMPTY_FEED);
    // Another device knows none of them.
    let other = f.second_device();
    assert_eq!(
        f.writes(&software(ADDR2, UBUNTU), END),
        [version_new(other, "openssh", "9.6p1")]
    );
}

#[test]
fn a_banner_stored_before_its_pack_is_not_reported_but_counts_as_known() {
    let f = setup();
    enable_at(&f, NOON - 30 * DAY);
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    let device = f.holder(acme(1));
    // No pack is applied.
    assert_eq!(f.writes(&ssh(UBUNTU), END), EMPTY_FEED);
    assert_eq!(f.software_of(CUSTOMER).len(), 1);
    f.clear_feed();
    apply_pack(&f.store, "20261218.1", |_| {});
    while !f.store.recompute_dai_customer(CUSTOMER, NOW).unwrap() {}
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(f.writes(&ssh(UBUNTU), END + 1), EMPTY_FEED);
    // The stored one gives its version by the pack applied now.
    assert_eq!(
        f.writes(&ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-4"), END + 1),
        EMPTY_FEED
    );
    assert_eq!(
        f.writes(&ssh("SSH-2.0-OpenSSH_9.7p1 Ubuntu-4"), END + 1),
        [version_new(device, "openssh", "9.7p1")]
    );
}

#[test]
fn only_ssh_server_banners_are_reported_and_compared() {
    let (f, device) = with_device();
    for (side, source, text) in [
        (DaiSide::Client, DaiSoftwareSource::Ssh, UBUNTU),
        (DaiSide::Server, DaiSoftwareSource::TlsCertSubject, UBUNTU),
        (
            DaiSide::Client,
            DaiSoftwareSource::HttpUserAgent,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
        ),
    ] {
        let body = Body::SoftwareString {
            ip: ip(ADDR),
            side,
            source,
            text: text.to_string(),
        };
        assert_eq!(f.writes(&body, END), EMPTY_FEED, "{side:?} {source:?}");
    }
    assert_eq!(f.software_of(CUSTOMER).len(), 3);
    assert_eq!(
        f.writes(&ssh(UBUNTU), END),
        [version_new(device, "openssh", "9.6p1")]
    );
}

// ---- Logons ----

#[test]
fn an_accepted_o4_and_a_successful_o5_record_the_device() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    let bob = f.known_in_domain("bob");
    let nothing = |body: &Body| {
        assert_eq!(f.writes(body, END), EMPTY_FEED, "{body:?}");
        assert_eq!(f.uses(), BTreeMap::new(), "{body:?}");
    };
    // Failures, and an O6 whatever it says.
    nothing(&o4(ADDR, "alice", false));
    nothing(&o5(ADDR, "bob", false));
    for success in [None, Some(false), Some(true)] {
        nothing(&Body::AccountString {
            client_ip: ip(ADDR),
            server_ip: ip(KDC),
            source: DaiAccountSource::Ldap,
            account: "CORP\\bob".to_string(),
            success,
        });
    }
    // An address no device is bound to.
    nothing(&o4("10.0.0.99", "alice", true));

    assert_eq!(
        f.writes(&o4(ADDR, "alice", true), END),
        [first_use(alice, device)]
    );
    let (_, row) = f.feed_of(CUSTOMER).remove(0);
    assert_eq!((row.recorded_at, row.observed_at), (NOON, END));
    assert_eq!(
        f.writes(&o5(ADDR, "bob", true), END),
        [first_use(bob, device)]
    );
    assert_eq!(
        f.uses(),
        BTreeMap::from([((alice, device), (END, END)), ((bob, device), (END, END)),])
    );
}

#[test]
fn a_known_device_is_not_reported_and_its_times_widen() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    let body = o4(ADDR, "alice", true);
    assert_eq!(f.writes(&body, END).len(), 1);
    // NOON is 22:15 UTC, so an hour later is of the same date.
    for (time, times) in [
        (END + HOUR, (END, END)),
        (END - DAY, (END - DAY, END)),
        (END + 2 * HOUR, (END - DAY, END + 2 * HOUR)),
        (END + 3 * HOUR, (END - DAY, END + 2 * HOUR)),
    ] {
        assert_eq!(f.writes(&body, time), EMPTY_FEED);
        assert_eq!(f.uses(), BTreeMap::from([((alice, device), times)]));
    }
}

#[test]
fn an_observation_merged_into_an_applied_one_records_nothing() {
    let (f, _) = with_device();
    f.known(["alice"]);
    let body = o4(ADDR, "alice", true);
    assert_eq!(f.writes(&body, END).len(), 1);
    // Without the row the first application left, one written again would
    // show.
    let dai = f.dai();
    dai.delete_prefix(&dai.account_devices, &customer_key(CUSTOMER))
        .unwrap();
    assert_eq!(f.writes(&body, END), EMPTY_FEED);
    assert_eq!(f.uses(), BTreeMap::new());

    let start = session(
        "alice@corp.local",
        END,
        DaiAcctStatus::Start,
        Some("10.0.0.9"),
    );
    observe(&f.store, &start, END, NOON);
    assert_eq!(f.uses().len(), 1);
    dai.delete_prefix(&dai.account_devices, &customer_key(CUSTOMER))
        .unwrap();
    assert_eq!(f.writes(&start, END), EMPTY_FEED);
    assert_eq!(f.uses(), BTreeMap::new());
}

#[test]
fn a_machine_account_is_never_recorded() {
    let (f, _) = with_device();
    f.propose_realm(CUSTOMER, "CORP");
    for (time, body) in [
        (m(0), o4(ADDR, "pc01$", true)),
        (END, o4(ADDR, "pc01$", true)),
        (m(0), o5(ADDR, "pc02$", true)),
        (END, o5(ADDR, "pc02$", true)),
        (
            m(1),
            session(
                "host/pc03.corp.local",
                m(1),
                DaiAcctStatus::Start,
                Some("10.0.0.9"),
            ),
        ),
        (
            m(1) + LEARNING,
            session(
                "host/pc03.corp.local",
                m(1) + LEARNING,
                DaiAcctStatus::Interim,
                Some("10.0.0.9"),
            ),
        ),
    ] {
        f.clear_feed();
        observe(&f.store, &body, time, NOON);
        assert!(
            f.written()
                .iter()
                .all(|change| matches!(change, FeedChange::NewDevice { .. })),
            "{body:?}"
        );
    }
    assert_eq!(f.rows_of(ACCOUNTS, CUSTOMER).len(), 3);
    // The session did show the last on its device.
    assert_ne!(f.count("dai device accounts"), 0);
    assert_eq!(f.uses(), BTreeMap::new());
}

#[test]
fn a_privileged_account_writes_only_its_own_kind() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    let other = f.second_device();
    let mark = |privileged| {
        let revision = {
            let dai = f.dai();
            dai.read(|txn| {
                let key = super::super::super::super::account::account_key(CUSTOMER, alice);
                Ok(Dai::get_row::<AccountRow>(txn, &dai.accounts, &key)?
                    .unwrap()
                    .revision)
            })
            .unwrap()
        };
        f.store
            .update_dai_account(CUSTOMER, alice, revision, None, Some(privileged))
            .unwrap();
    };
    f.clear_feed();
    mark(DaiOperatorPrivilege::Privileged);
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(
        f.writes(&o4(ADDR, "alice", true), END),
        [privileged_use(alice, device)]
    );
    // What counts is how it is marked at that time.
    mark(DaiOperatorPrivilege::NotPrivileged);
    assert_eq!(f.writes(&o4(ADDR, "alice", true), END + 1), EMPTY_FEED);
    assert_eq!(
        f.writes(&o4(ADDR2, "alice", true), END),
        [first_use(alice, other)]
    );
}

#[test]
fn an_account_the_daily_cap_refuses_records_nothing() {
    use super::super::super::super::{account::ACCOUNT_CAP, observation::server_counter_key};

    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    // Past the 7 days after the first enabling, which the cap spares.
    let now = END + DAY;
    let counted = DaiCounterKind::AccountsCreated;
    let key = server_counter_key(CUSTOMER, counted, date_of(now).unwrap(), ip(KDC));
    let dai = f.dai();
    dai.write(|txn| Dai::put_row(txn, &dai.counters, &key, &ACCOUNT_CAP))
        .unwrap();
    f.clear_feed();
    observe(&f.store, &o4(ADDR, "carol", true), END, now);
    assert_eq!(f.find_account("CAROL@CORP.LOCAL"), None);
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(f.uses(), BTreeMap::new());
    // The use of one there is already is recorded.
    observe(&f.store, &o4(ADDR, "alice", true), END, now);
    assert_eq!(f.written(), [first_use(alice, device)]);
}

// ---- RADIUS ----

/// Returns a fixture whose customer has the device of [`RADIUS_MAC`], seen at
/// [`ADDR2`], and the account [`session`] names `alice@corp.local`, first
/// seen at `m(0)`.
fn with_radius_device() -> (Fixture, Uuid, Uuid) {
    let f = learned();
    observe(&f.store, &ack_at(m(0), ADDR2, RADIUS_MAC), m(0), NOON);
    let [alice] = f.known(["alice"]);
    let device = f.holder(RADIUS_MAC);
    f.clear_feed();
    (f, device, alice)
}

const ALICE: &str = "alice@corp.local";

#[test]
fn a_session_reports_its_account_and_device_once() {
    for (first, addr) in [
        (DaiAcctStatus::Start, Some("10.0.0.9")),
        (DaiAcctStatus::Interim, Some("10.0.0.9")),
        (DaiAcctStatus::Start, None),
        (DaiAcctStatus::Interim, None),
    ] {
        let (f, device, alice) = with_radius_device();
        assert_eq!(
            f.writes(&session(ALICE, END, first, addr), END),
            [first_use(alice, device)],
            "{first:?} {addr:?}"
        );
        assert_eq!(f.uses(), BTreeMap::from([((alice, device), (END, END))]));
        for (status, time) in [
            (DaiAcctStatus::Interim, END + 10 * MINUTE),
            (DaiAcctStatus::Stop, END + 20 * MINUTE),
        ] {
            assert_eq!(
                f.writes(&session(ALICE, time, status, addr), time),
                EMPTY_FEED,
                "{status:?}"
            );
        }
        assert_eq!(f.uses().len(), 1);
    }
}

#[test]
fn a_record_that_recomputes_its_session_reports_once() {
    let (f, device, alice) = with_radius_device();
    let addr = Some("10.0.0.9");
    let start = END - HOUR;
    let stop = END + HOUR;
    // A Stop applied first has no interval to end.
    let last = session(ALICE, stop, DaiAcctStatus::Stop, addr);
    assert_eq!(f.writes(&last, stop), EMPTY_FEED);
    assert_eq!(f.uses(), BTreeMap::new());
    // The record before it has the session derived again, up to the Stop.
    assert_eq!(
        f.writes(&session(ALICE, END, DaiAcctStatus::Interim, addr), END),
        [first_use(alice, device)]
    );
    assert_eq!(f.uses(), BTreeMap::from([((alice, device), (END, END))]));
    // A late Start recomputes both of the others and only lowers the time.
    assert_eq!(
        f.writes(&session(ALICE, start, DaiAcctStatus::Start, addr), start),
        EMPTY_FEED
    );
    assert_eq!(f.uses(), BTreeMap::from([((alice, device), (start, END))]));
}

#[test]
fn a_late_record_reports_none_of_the_records_it_recomputes() {
    let (f, device, alice) = with_radius_device();
    let addr = Some("10.0.0.9");
    let time = END + HOUR;
    observe(
        &f.store,
        &session(ALICE, time, DaiAcctStatus::Interim, addr),
        time,
        NOON,
    );
    let dai = f.dai();
    dai.delete_prefix(&dai.account_devices, &customer_key(CUSTOMER))
        .unwrap();
    // A late record of another session at the address: the replay derives
    // alice's again, but only bob's record is applied.
    observe(&f.store, &o4("10.0.0.99", "bob", true), m(0), NOON);
    let bob = f.account_id("BOB@CORP.LOCAL");
    let late = session("bob@corp.local", END, DaiAcctStatus::Start, addr);
    assert_eq!(f.writes(&late, END), [first_use(bob, device)]);
    assert_eq!(f.uses(), BTreeMap::from([((bob, device), (END, END))]));
    assert_ne!(alice, bob);
}

#[test]
fn a_device_a_later_record_finds_is_recorded_with_that_record() {
    let f = learned();
    let [alice] = f.known(["alice"]);
    // A locally administered MAC creates no device by itself.
    let mac = [2, 0, 0, 0, 0, 9];
    let of = |time, status| {
        let mut body = session(ALICE, time, status, None);
        if let Body::RadiusSession { calling_mac, .. } = &mut body {
            *calling_mac = Some(mac);
        }
        body
    };
    let start = END;
    assert_eq!(
        f.writes(&of(start, DaiAcctStatus::Start), start),
        EMPTY_FEED
    );
    assert_eq!(f.uses(), BTreeMap::new());
    let found = start + 5 * MINUTE;
    let lease = ack_at(found, ADDR2, mac);
    assert_eq!(f.writes(&lease, found), [created(f.holder(mac))]);
    let device = f.holder(mac);
    assert_eq!(f.uses(), BTreeMap::new());
    let next = start + 10 * MINUTE;
    assert_eq!(
        f.writes(&of(next, DaiAcctStatus::Interim), next),
        [first_use(alice, device)]
    );
    assert_eq!(f.uses(), BTreeMap::from([((alice, device), (next, next))]));
}

#[test]
fn a_vpn_session_and_one_without_an_account_record_nothing() {
    let (f, _, _) = with_radius_device();
    let mut vpn = session(ALICE, END, DaiAcctStatus::Start, Some("10.0.0.9"));
    if let Body::RadiusSession { nas_port_type, .. } = &mut vpn {
        *nas_port_type = 5;
    }
    assert_eq!(f.writes(&vpn, END), EMPTY_FEED);
    let mab = session("000000000009", END, DaiAcctStatus::Start, Some("10.0.0.8"));
    assert_eq!(f.writes(&mab, END), EMPTY_FEED);
    assert_eq!(f.uses(), BTreeMap::new());
}

// ---- Learning periods ----

#[test]
fn the_customers_learning_period_holds_back_each_kind_to_its_end() {
    let (f, device) = with_device();
    let [alice, bob] = f.known(["alice", "bob"]);
    // The device's and the accounts' periods end before the customer's.
    enable_at(&f, m(0) + DAY);
    let end = END + DAY;
    for body in [service(22), ssh(UBUNTU), o4(ADDR, "alice", true)] {
        assert_eq!(f.writes(&body, end - 1), EMPTY_FEED, "{body:?}");
        // Its row is there, so nothing is reported later.
        assert_eq!(f.writes(&body, end), EMPTY_FEED, "{body:?}");
    }
    assert!(f.uses().contains_key(&(alice, device)));
    for (body, change) in [
        (service(23), service_new(device, 23, 6)),
        (
            ssh("SSH-2.0-OpenSSH_9.7p1 Ubuntu-1"),
            version_new(device, "openssh", "9.7p1"),
        ),
        (o4(ADDR, "bob", true), first_use(bob, device)),
    ] {
        assert_eq!(f.writes(&body, end), [change]);
    }
}

#[test]
fn a_devices_learning_period_holds_back_its_services_and_software_to_its_end() {
    let (f, observed) = with_device();
    // One an import created and one split from it, both at NOW.
    let imported = f.import_rows(&[row("asset", &[acme(3), acme(4)])])[0];
    let split = f.split_off(imported, acme(4));
    observe(&f.store, &ack_at(m(1), "10.0.0.3", acme(3)), m(1), NOON);
    observe(&f.store, &ack_at(m(1), "10.0.0.4", acme(4)), m(1), NOON);
    for (device, addr, created) in [
        (observed, ADDR, m(0)),
        (imported, "10.0.0.3", NOW),
        (split, "10.0.0.4", NOW),
    ] {
        assert_eq!(f.device(device).created, created);
        let end = created + LEARNING;
        let on = |port| Body::Service {
            server_ip: ip(addr),
            port,
            proto: 6,
            external_client: false,
        };
        let banner = |version: &str| software(addr, &format!("SSH-2.0-OpenSSH_{version} Ubuntu-1"));
        for body in [on(22), banner("9.6p1")] {
            assert_eq!(f.writes(&body, end - 1), EMPTY_FEED, "{addr} {body:?}");
            assert_eq!(f.writes(&body, end), EMPTY_FEED, "{addr} {body:?}");
        }
        assert_eq!(f.writes(&on(23), end), [service_new(device, 23, 6)]);
        assert_eq!(
            f.writes(&banner("9.7p1"), end),
            [version_new(device, "openssh", "9.7p1")]
        );
        // Another banner of the version seen in the period.
        let again = software(addr, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-2");
        assert_eq!(f.writes(&again, end), EMPTY_FEED);
    }
}

#[test]
fn an_accounts_learning_period_holds_back_its_devices_to_its_end() {
    let (f, device) = with_device();
    let [alice, bob] = f.known(["alice", "bob"]);
    let other = f.second_device();
    // One nanosecond before the end nothing is written, then or later.
    let body = o4(ADDR, "alice", true);
    assert_eq!(f.writes(&body, END - 1), EMPTY_FEED);
    assert_eq!(f.writes(&body, END), EMPTY_FEED);
    assert_eq!(
        f.writes(&o4(ADDR2, "alice", true), END),
        [first_use(alice, other)]
    );
    assert_eq!(f.uses().len(), 2);
    assert_eq!(
        f.writes(&o4(ADDR, "bob", true), END),
        [first_use(bob, device)]
    );
    // A device has no such period: an account's use of a new one is written
    // beside it.
    let lease = ack_at(END, "10.0.0.3", acme(3));
    assert_eq!(f.writes(&lease, END), [created(f.holder(acme(3)))]);
    assert_eq!(
        f.writes(&o4("10.0.0.3", "alice", true), END),
        [first_use(alice, f.holder(acme(3)))]
    );
    // An account's first logon creates it, in its own period.
    assert_eq!(f.writes(&o4(ADDR, "carol", true), END), EMPTY_FEED);
    drop(f);

    // The same of a session's account, by the time of the record.
    let (f, device, alice) = with_radius_device();
    let start = session(ALICE, END - 1, DaiAcctStatus::Start, None);
    assert_eq!(f.writes(&start, END - 1), EMPTY_FEED);
    assert_eq!(f.uses().len(), 1);
    let next = session(ALICE, END, DaiAcctStatus::Interim, None);
    assert_eq!(f.writes(&next, END), EMPTY_FEED);
    let dai = f.dai();
    dai.delete_prefix(&dai.account_devices, &customer_key(CUSTOMER))
        .unwrap();
    let next = session(ALICE, END + 1, DaiAcctStatus::Interim, None);
    assert_eq!(f.writes(&next, END + 1), [first_use(alice, device)]);
}

// ---- Retries ----

#[test]
fn a_retried_application_writes_each_new_kind_once() {
    let (f, device) = with_software();
    let [alice] = f.known(["alice"]);
    let logon = o4(ADDR, "alice", true);
    for (body, expected) in [
        (service(22), vec![service_new(device, 22, 6)]),
        (
            ssh("SSH-2.0-alpha_1.0 beta_2.0"),
            vec![
                version_new(device, "alpha", "1.0"),
                version_new(device, "beta", "2.0"),
            ],
        ),
        (logon, vec![first_use(alice, device)]),
    ] {
        let retries = Rc::new(Cell::new(0));
        let (store, counted) = (Rc::clone(&f.store), Rc::clone(&retries));
        set_before_apply_commit_hook(Box::new(move |_| {
            counted.set(counted.get() + 1);
            for activity in [
                crate::DaiActivityChange::Hidden,
                crate::DaiActivityChange::Active,
            ] {
                store
                    .set_dai_device_states(CUSTOMER, &[device], None, Some(activity))
                    .unwrap();
            }
        }));
        assert_eq!(f.writes(&body, END), expected, "{body:?}");
        assert_eq!(retries.get(), 1);
    }
    assert_eq!(f.uses().len(), 1);
}

#[test]
fn two_applications_at_once_report_what_both_add_once() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    // Each pair of bodies gives the same new thing.
    for (one, two, change) in [
        (service(22), service(22), service_new(device, 22, 6)),
        (
            ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-1"),
            ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-2"),
            version_new(device, "openssh", "9.6p1"),
        ),
        (
            o4(ADDR, "alice", true),
            o4(ADDR, "alice", true),
            first_use(alice, device),
        ),
    ] {
        // The other application is the store's, so that it has its packs too.
        let store = Rc::clone(&f.store);
        set_before_apply_commit_hook(Box::new(move |_| {
            let (time, slot) = (END + 1, slot_floor(END + 1).unwrap());
            enqueue_in(&store.dai(), B, slot, &two, time, time);
            store
                .apply_dai_slot(B, slot, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
                .unwrap();
        }));
        assert_eq!(f.writes(&one, END), [change]);
        // The other one committed first, and wrote it.
        let (_, row) = f.feed_of(CUSTOMER).remove(0);
        assert_eq!(row.observed_at, END + 1);
    }
}

// ---- Merges and splits ----

#[test]
fn a_device_merge_moves_the_devices_accounts_used() {
    let (f, survivor) = with_device();
    let absorbed = f.second_device();
    let [alice, bob] = f.known(["alice", "bob"]);
    f.put_use(alice, survivor, END + DAY, END + 3 * DAY);
    f.put_use(alice, absorbed, END, END + 2 * DAY);
    f.put_use(bob, absorbed, END, END + DAY);
    // A service and a banner of the absorbed device.
    for body in [
        Body::Service {
            server_ip: ip(ADDR2),
            port: 22,
            proto: 6,
            external_client: false,
        },
        software(ADDR2, UBUNTU),
    ] {
        assert_eq!(f.writes(&body, END).len(), 1);
    }
    f.clear_feed();
    f.merge_into(survivor, absorbed);
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(
        f.uses(),
        BTreeMap::from([
            ((alice, survivor), (END, END + 3 * DAY)),
            ((bob, survivor), (END, END + DAY)),
        ])
    );
    let time = END + 4 * DAY;
    for body in [
        o4(ADDR, "alice", true),
        o4(ADDR2, "alice", true),
        o4(ADDR, "bob", true),
        o4(ADDR2, "bob", true),
        service(22),
        ssh(UBUNTU),
        ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-4"),
    ] {
        assert_eq!(f.writes(&body, time), EMPTY_FEED, "{body:?}");
    }
}

#[test]
fn a_device_split_copies_the_devices_accounts_used() {
    let f = learned();
    observe(&f.store, &ack(m(0), acme(1)), m(0), NOON);
    let original = f.holder(acme(1));
    let second = f.second_device();
    f.merge_into(original, second);
    let [alice, bob] = f.known(["alice", "bob"]);
    f.put_use(alice, original, END, END + DAY);
    // A use of an unrelated device is left alone.
    observe(&f.store, &ack_at(m(0), "10.0.0.3", acme(3)), m(0), NOON);
    let unrelated = f.holder(acme(3));
    f.put_use(bob, unrelated, END, END);
    f.clear_feed();
    let new = f.split_off(original, globex(2));
    assert_eq!(f.written(), EMPTY_FEED);
    let times = (END, END + DAY);
    assert_eq!(
        f.uses(),
        BTreeMap::from([
            ((alice, original), times),
            ((alice, new), times),
            ((bob, unrelated), (END, END)),
        ])
    );
    // The address of the moved identifier is the new device's from the split
    // on, and alice is reported on neither.
    let time = NOW + LEARNING;
    observe(&f.store, &ack_at(time, ADDR2, globex(2)), time, NOON);
    for addr in [ADDR, ADDR2] {
        assert_eq!(
            f.writes(&o4(addr, "alice", true), time + 1),
            EMPTY_FEED,
            "{addr}"
        );
    }
    assert_eq!(f.uses().len(), 3);
    assert_eq!(
        f.writes(&o4(ADDR2, "bob", true), time + 1),
        [first_use(bob, new)]
    );
}

#[test]
fn an_account_merge_moves_its_devices() {
    let (f, device) = with_device();
    let other = f.second_device();
    let [survivor] = f.known(["alice"]);
    let absorbed = f.known_in_domain("alice");
    f.put_use(survivor, device, END + DAY, END + 3 * DAY);
    f.put_use(absorbed, device, END, END + 2 * DAY);
    f.put_use(absorbed, other, END, END + DAY);
    f.clear_feed();
    f.map_corp();
    assert_eq!(f.written(), EMPTY_FEED);
    assert_eq!(f.account_id("ALICE@CORP.LOCAL"), survivor);
    assert_eq!(f.find_account("CORP\\ALICE"), None);
    assert_eq!(
        f.uses(),
        BTreeMap::from([
            ((survivor, device), (END, END + 3 * DAY)),
            ((survivor, other), (END, END + DAY)),
        ])
    );
    for body in [
        o4(ADDR, "alice", true),
        o4(ADDR2, "alice", true),
        o5(ADDR, "alice", true),
        o5(ADDR2, "alice", true),
    ] {
        assert_eq!(f.writes(&body, END + 4 * DAY), EMPTY_FEED, "{body:?}");
    }
}

#[test]
fn a_row_added_during_a_device_merge_ends_up_under_the_survivor() {
    // The application commits first, then the merge does.
    for is_merge_first in [false, true] {
        let (f, survivor) = with_device();
        let absorbed = f.second_device();
        let [alice] = f.known(["alice"]);
        let logon = o4(ADDR2, "alice", true);
        f.clear_feed();
        if is_merge_first {
            set_before_apply_commit_hook(Box::new(move |db| {
                open_dai(db)
                    .merge_devices(
                        CUSTOMER,
                        survivor,
                        &[absorbed],
                        &DaiDeviceContextEdit::default(),
                        &NOW,
                    )
                    .unwrap();
            }));
            observe(&f.store, &logon, END, NOON);
            assert_eq!(f.written(), [first_use(alice, survivor)]);
        } else {
            set_before_operation_commit_hook(Box::new(move |db| observe_in(db, &logon, END)));
            f.merge_into(survivor, absorbed);
            assert_eq!(f.written(), [first_use(alice, absorbed)]);
        }
        assert_eq!(
            f.uses(),
            BTreeMap::from([((alice, survivor), (END, END))]),
            "{is_merge_first}"
        );
    }
}

#[test]
fn a_row_added_during_a_device_split_is_under_the_current_devices() {
    for is_split_first in [false, true] {
        let (f, original) = with_device();
        let second = f.second_device();
        f.merge_into(original, second);
        let [alice] = f.known(["alice"]);
        // An address that stays with the original device.
        let logon = o4(ADDR, "alice", true);
        f.clear_feed();
        if is_split_first {
            set_before_apply_commit_hook(Box::new(move |db| {
                open_dai(db)
                    .split_device(
                        CUSTOMER,
                        original,
                        &[DaiIdentifier::from(&id(globex(2)))],
                        &NOW,
                    )
                    .unwrap();
            }));
            observe(&f.store, &logon, END, NOON);
        } else {
            set_before_operation_commit_hook(Box::new(move |db| observe_in(db, &logon, END)));
            f.split_off(original, globex(2));
        }
        assert_eq!(f.written(), [first_use(alice, original)]);
        let new = f.holder(globex(2));
        assert_ne!(new, original);
        let mut expected = BTreeMap::from([((alice, original), (END, END))]);
        if !is_split_first {
            expected.insert((alice, new), (END, END));
        }
        assert_eq!(f.uses(), expected, "{is_split_first}");
    }
}

#[test]
fn a_row_added_during_an_account_merge_ends_up_under_the_survivor() {
    for is_merge_first in [false, true] {
        let (f, device) = with_device();
        let [survivor] = f.known(["alice"]);
        let absorbed = f.known_in_domain("alice");
        let logon = o5(ADDR, "alice", true);
        f.clear_feed();
        if is_merge_first {
            set_before_apply_commit_hook(Box::new(move |db| {
                open_dai(db)
                    .replace_netbios_realms(CUSTOMER, 0, &[corp_mapping()], NOW)
                    .unwrap();
            }));
            observe(&f.store, &logon, END, NOON);
            assert_eq!(f.written(), [first_use(survivor, device)]);
        } else {
            set_netbios_replaced_hook(Box::new(move |db| observe_in(db, &logon, END)));
            f.map_corp();
            assert_eq!(f.written(), [first_use(absorbed, device)]);
        }
        assert_eq!(
            f.uses(),
            BTreeMap::from([((survivor, device), (END, END))]),
            "{is_merge_first}"
        );
    }
}

#[test]
fn an_account_merge_during_a_device_split_loses_no_row() {
    let f = learned();
    // The device has no binding, so the split replays none, which would read
    // the settings the account merge writes.
    let original = f.import_rows(&[row("asset", &[acme(3), acme(4)])])[0];
    let [survivor] = f.known(["alice"]);
    let absorbed = f.known_in_domain("alice");
    f.put_use(absorbed, original, END, END);
    // The row the split scans is the absorbed account's, which is gone when
    // it is read again.
    set_account_devices_scanned_hook(Box::new(|db| {
        open_dai(db)
            .replace_netbios_realms(CUSTOMER, 0, &[corp_mapping()], NOW)
            .unwrap();
    }));
    let new = f.split_off(original, acme(4));
    assert_eq!(f.find_account("CORP\\ALICE"), None);
    assert_eq!(
        f.uses(),
        BTreeMap::from([
            ((survivor, original), (END, END)),
            ((survivor, new), (END, END)),
        ])
    );
}

// ---- Retention, deletion and restore ----

#[test]
fn retention_deletes_a_use_after_180_days_and_then_its_account() {
    let (f, device) = with_device();
    let [alice, bob] = f.known(["alice", "bob"]);
    f.put_use(alice, device, END, END);
    f.put_use(bob, device, m(0), END + 1);
    // Both accounts were last seen at m(0), and nothing else refers to them.
    f.retention(END + 180 * DAY);
    assert_eq!(f.uses().len(), 2);
    f.retention(END + 180 * DAY + 1);
    assert_eq!(f.uses(), BTreeMap::from([((bob, device), (m(0), END + 1))]));
    assert_eq!(f.find_account("ALICE@CORP.LOCAL"), None);
    assert_eq!(f.find_account("BOB@CORP.LOCAL"), Some(bob));
    f.retention(END + 180 * DAY + 2);
    assert_eq!(f.uses(), BTreeMap::new());
    assert_eq!(f.find_account("BOB@CORP.LOCAL"), None);
    assert!(!f.rows_of(FEED, CUSTOMER).iter().any(|(_, value)| {
        let row: FeedRow = super::super::super::super::super::deserialize(value).unwrap();
        matches!(row.change, FeedChange::AccountFirstDevice { .. })
    }));
}

#[test]
fn a_use_added_while_its_account_expires_keeps_the_account() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    // The row is of a time that keeps it, though the account is old.
    set_accounts_scanned_hook(Box::new(move |db| {
        let dai = open_dai(db);
        dai.write(|txn| {
            dai.record_account_device(txn, CUSTOMER, alice, device, (LATE, LATE))
                .map(drop)
        })
        .unwrap();
    }));
    f.retention(LATE);
    assert_eq!(f.uses().len(), 1);
    assert_eq!(f.find_account("ALICE@CORP.LOCAL"), Some(alice));
}

#[test]
fn a_customer_deletion_deletes_its_uses_only() {
    let (f, device) = with_device();
    let [alice] = f.known(["alice"]);
    f.put_use(alice, device, END, END);
    let dai = f.dai();
    let others = [OTHER, 0x0100, u32::MAX];
    dai.write(|txn| {
        for customer in others {
            Dai::put_row(
                txn,
                &dai.account_devices,
                &account_device_key(customer, alice, device),
                &AccountDeviceRow {
                    first: END,
                    last: END,
                },
            )?;
        }
        Ok(())
    })
    .unwrap();
    let mut expected = f.rows(ACCOUNT_DEVICES);
    expected.retain(|(key, _)| !key.starts_with(&customer_key(CUSTOMER)));
    assert_eq!(expected.len(), others.len());
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.rows(ACCOUNT_DEVICES), expected);
}

#[test]
fn a_restored_store_has_the_uses_of_its_backup() {
    let (mut f, device) = with_device();
    let [alice, bob] = f.known(["alice", "bob"]);
    f.put_use(alice, device, END, END);
    let before = f.uses();
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.put_use(bob, device, END, END);
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!(f.uses(), before);
}

// ---- Reads ----

#[test]
fn a_change_has_its_account_as_it_is_now() {
    let (f, device) = with_device();
    let [survivor] = f.known(["alice"]);
    let absorbed = f.known_in_domain("alice");
    let gone = uuid(9);
    f.clear_feed();
    append(
        &f.dai(),
        CUSTOMER,
        NOON,
        &[
            first_use(absorbed, device),
            privileged_use(survivor, device),
            first_use(gone, device),
            created(device),
        ],
    );
    let read = || -> Vec<Option<DaiFeedAccount>> {
        f.page(&request(OLDEST, None, 500))
            .changes
            .into_iter()
            .map(|entry| match entry.change {
                DaiFeedChange::AccountFirstDevice {
                    account,
                    device: on,
                }
                | DaiFeedChange::PrivilegedAccountFirstDevice {
                    account,
                    device: on,
                } => {
                    assert_eq!(on.device, device);
                    Some(account)
                }
                DaiFeedChange::NewDevice { .. } => None,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let named = |account, name: &str| {
        Some(DaiFeedAccount {
            account,
            name: Some(name.to_string()),
        })
    };
    let merged = named(survivor, "ALICE@CORP.LOCAL");
    assert_eq!(
        read(),
        [
            named(absorbed, "CORP\\ALICE"),
            merged.clone(),
            Some(nameless(gone)),
            None,
        ]
    );
    // The merge between the snapshot and the reads is not seen, and then it
    // is.
    set_after_read_snapshot_hook(Box::new(move |db| {
        open_dai(db)
            .replace_netbios_realms(CUSTOMER, 0, &[corp_mapping()], NOW)
            .unwrap();
    }));
    assert_eq!(read()[0], named(absorbed, "CORP\\ALICE"));
    assert_eq!(read(), [merged.clone(), merged, Some(nameless(gone)), None]);
}
