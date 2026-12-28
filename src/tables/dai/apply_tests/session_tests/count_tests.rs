//! Tests of what a logon of an endpoint counts, of its remote subject and of the
//! first use of a device.

use DaiHostLogonWay::{Console, Network, Remote, Ssh};
use DaiHostOsFamily::{Linux, Windows};

use super::{
    super::super::{
        account::LogonOutcome,
        account_device::{AccountDeviceRow, account_device_key},
        change_feed::FeedRow,
        hash::session_hash,
        radius::{RadiusAccountRow, device_account_key},
    },
    *,
};
use crate::{
    DaiNetworkSite, DaiUnknownSiteNetwork,
    tables::{DAI_CHANGE_FEED, DAI_UNKNOWN_SITE_ADDRESSES},
};

const ALICE: &str = "CORP\\ALICE";
/// An internal address, and one that is not.
const INSIDE: &str = "10.0.0.5";
const OUTSIDE: &str = "203.0.113.5";

/// A logon over the network to Windows endpoint 1, seen from `first` to `last`.
fn network(first: i64, last: i64, count: u32) -> Rec {
    Rec {
        way: Network,
        session: None,
        time: None,
        last,
        count,
        ..start(0, first)
    }
}

fn sudo(name: &'static str, first: i64, count: u32) -> Rec {
    Rec {
        os: Linux,
        session: None,
        time: None,
        domain: None,
        name,
        count,
        sudo: true,
        ..start(0, first)
    }
}

fn dev(device: Uuid) -> String {
    format!("dev:{device}")
}

/// A mapping of `cidr` to `site`, for the records of endpoint `server` only if
/// it is one.
fn at_site(cidr: &str, server: Option<u128>, site: &str) -> DaiNetworkSite {
    DaiNetworkSite {
        network: cidr.parse().unwrap(),
        server: server.map(id),
        site: site.to_string(),
    }
}

impl Fixture {
    fn logon_rows(&self) -> Vec<(LogonKey, LogonRow)> {
        self.rows_of(DAI_LOGONS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                (
                    decode_logon_key(&key).unwrap().1,
                    deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    /// Returns the date, the source, the protocol and the successes of each logon
    /// row.
    fn counted(&self) -> Vec<(i32, String, u8, u64)> {
        self.logon_rows()
            .into_iter()
            .map(|(key, row)| {
                assert_eq!((row.failure, row.unknown), (0, 0));
                (key.date, key.source, key.protocol, row.success)
            })
            .collect()
    }

    fn left_out(&self) -> Vec<DaiDailyCount> {
        self.store
            .dai_host_collection_status(CUSTOMER, NOON)
            .unwrap()
            .logons_without_device
    }

    /// Returns the remote subject of the one session of endpoint `n`.
    fn subject_of(&self, n: u128) -> Option<String> {
        let mut rows = self
            .session_rows()
            .into_iter()
            .filter(|((endpoint, _, _), _)| *endpoint == id(n));
        let (_, row) = rows.next().expect("a session");
        assert!(rows.next().is_none());
        row.remote_subject
    }

    fn use_count(&self) -> usize {
        self.rows_of(DAI_ACCOUNT_DEVICES, CUSTOMER).len()
    }

    fn feed_changes(&self) -> Vec<(i64, FeedChange)> {
        self.rows_of(DAI_CHANGE_FEED, CUSTOMER)
            .into_iter()
            .map(|(_, value)| deserialize::<FeedRow>(&value).unwrap())
            .map(|row| (row.observed_at, row.change))
            .collect()
    }

    fn unknown_site_networks(&self) -> Vec<DaiUnknownSiteNetwork> {
        let status = self.store.dai_host_collection_status(CUSTOMER, NOON);
        let status = status.unwrap();
        assert_eq!(status.unknown_site_endpoint_networks, []);
        status.unknown_site_record_networks
    }

    fn network_sites(&self, rows: &[DaiNetworkSite]) {
        let revision = self.store.dai_network_sites(CUSTOMER).unwrap().revision;
        self.store
            .replace_dai_network_sites(CUSTOMER, revision, rows)
            .unwrap();
    }
}

// ---- Counts ----

#[test]
fn each_system_and_way_counts_as_its_own_protocol() {
    let today = date_of(NOON).unwrap();
    for (os, way, protocol) in [
        (Windows, Console, Some(6)),
        (Windows, Remote, Some(7)),
        (Windows, Network, Some(8)),
        (Windows, Ssh, None),
        (Linux, Ssh, Some(9)),
        (Linux, Console, Some(10)),
        (Linux, Remote, None),
        (Linux, Network, None),
    ] {
        let f = hosts();
        let device = f.on_device(1, NOON);
        let rec = match (os, way) {
            (_, Network) => network(NOON, NOON, 1),
            (Windows, _) => start(X, NOON),
            (Linux, _) => ssh(1, 5, NOON),
        };
        let rec = Rec {
            os,
            way,
            ..rec.from(OUTSIDE)
        };
        f.at_now(NOON, &rec);
        let source = format!("ip:{OUTSIDE}");
        let expected: Vec<_> = protocol
            .map(|protocol| (today, source, protocol, 1))
            .into_iter()
            .collect();
        assert_eq!(f.counted(), expected, "{os:?} {way:?}");
        assert!(
            f.logon_rows()
                .iter()
                .all(|(key, _)| key.target == dev(device))
        );
        let sessions = usize::from(protocol.is_some() && way != Network);
        assert_eq!(f.session_rows().len(), sessions, "{os:?} {way:?}");
    }
    let numbers = [
        LogonProtocol::WindowsConsole,
        LogonProtocol::WindowsRemote,
        LogonProtocol::WindowsNetwork,
        LogonProtocol::Ssh,
        LogonProtocol::LinuxConsole,
        LogonProtocol::Sudo,
    ];
    assert_eq!(numbers.map(LogonProtocol::number), [6, 7, 8, 9, 10, 11]);
}

#[test]
fn a_session_counts_once_on_the_date_of_its_start() {
    let f = hosts();
    f.on_device(1, NOON);
    let midnight = (NOON / DAY + 1) * DAY;
    let date = date_of(NOON).unwrap();
    // The two starts of a logon on two dates, in either order, each sent twice.
    for (n, first, second) in [
        (1, midnight - NS, midnight + NS),
        (2, midnight + NS, midnight - NS),
    ] {
        f.on_device_if_none(n);
        let recs = [
            start(X, first).linked(Y).on(n),
            start(Y, second).linked(X).on(n),
        ];
        for send in 1..=2 {
            for rec in &recs {
                f.send_record(rec, send, NOON);
                f.apply_records(NOON);
            }
        }
        // An `end` that waits and is used changes no count.
        f.at_now(NOON, &end(Y, midnight + HOUR).on(n));
    }
    let dates: Vec<_> = f.counted();
    let mut dates: Vec<_> = dates.iter().map(|(date, _, _, n)| (*date, *n)).collect();
    dates.sort_unstable();
    assert_eq!(dates, [(date, 1), (date + 1, 1)]);
    let rows = f.logon_rows();
    assert!(rows.iter().all(|(_, row)| row.first_seen == row.last_seen));
}

/// Returns four starts, 50 seconds apart, of which each is near enough to the
/// next to be one logon with it, the first two by `alice` and the others by
/// `bob`. The first is at `first`.
fn chain(first: i64) -> [Rec; 4] {
    let at = |n: i64| first + n * 50 * NS;
    [
        start(X, at(0)).linked(Y),
        start(Y, at(1)).linked(X),
        start(X, at(2)).linked(Y).by("bob").from(OUTSIDE),
        start(Y, at(3)).linked(X).by("bob").from(OUTSIDE),
    ]
}

#[test]
fn a_chain_of_linked_starts_counts_two_logons_in_every_order() {
    let midnight = (NOON / DAY + 1) * DAY;
    let now = midnight + HOUR;
    let date = date_of(NOON).unwrap();
    // The date of each logon: the second starts before midnight, or after it.
    for (first, dates) in [
        (midnight - 100 * NS, [date, date + 1]),
        (midnight - HOUR, [date, date]),
    ] {
        let recs = chain(first);
        let f = hosts();
        let cases = orders(4)
            .into_iter()
            .flat_map(|order| [(order.clone(), false), (order, true)]);
        for (n, (order, at_once)) in (100..).zip(cases) {
            put_endpoint(&f, n, CUSTOMER);
            let device = f.on_device(n, NOON);
            for send in 1..=2 {
                for &at in &order {
                    f.send_record(&recs[at].on(n), send, now);
                    if !at_once {
                        f.apply_records(now);
                    }
                }
                f.apply_records(now);
            }

            let (alice, bob) = (f.id_of_account(ALICE), f.id_of_account("CORP\\BOB"));
            let mut sessions: Vec<_> = f
                .session_rows()
                .into_iter()
                .filter(|((endpoint, ..), _)| *endpoint == id(n))
                .map(|((_, start, _), row)| {
                    let second = row.second.expect("a second start");
                    let starts = (start.min(second.start), start.max(second.start));
                    assert_eq!(second.account, row.account);
                    assert_eq!(second.remote_subject, row.remote_subject);
                    let end = row.end.map(|end| (end.time, end.reason));
                    (starts, row.account, end)
                })
                .collect();
            sessions.sort_unstable_by_key(|(starts, ..)| *starts);
            let time = |at: usize| recs[at].first;
            let expected = [
                ((time(0), time(1)), alice, Some((time(2), Reused))),
                ((time(2), time(3)), bob, None),
            ];
            assert_eq!(sessions, expected, "{order:?} {at_once}");

            let mut counted: Vec<_> = f
                .logon_rows()
                .into_iter()
                .filter(|(key, _)| key.target == dev(device))
                .map(|(key, row)| (key.account, key.date, key.source, row.success))
                .collect();
            counted.sort_unstable_by_key(|(account, ..)| *account != alice);
            let expected = [
                (alice, dates[0], String::new(), 1),
                (bob, dates[1], format!("ip:{OUTSIDE}"), 1),
            ];
            assert_eq!(counted, expected, "{order:?} {at_once}");
            f.assert_counts_of_sessions(n, device);
        }
        f.assert_consistent();
        // Two for each endpoint.
        assert_eq!(f.use_count(), 96);
    }
}

impl Fixture {
    /// Asserts that the logon rows of `device`, the uses of it and the changes of
    /// first uses are those of the sessions of endpoint `n`, which alone is on it.
    fn assert_counts_of_sessions(&self, n: u128, device: Uuid) {
        let mut logons: BTreeMap<_, (u64, i64, i64)> = BTreeMap::new();
        let mut starts: BTreeMap<Uuid, BTreeSet<i64>> = BTreeMap::new();
        for ((endpoint, start, _), row) in self.session_rows() {
            if endpoint != id(n) {
                continue;
            }
            let source = row.remote_subject.unwrap_or_default();
            let logon = logons
                .entry((row.account, date_of(start).unwrap(), source))
                .or_insert((0, start, start));
            *logon = (logon.0 + 1, logon.1.min(start), logon.2.max(start));
            starts.entry(row.account).or_default().insert(start);
        }
        let stored: BTreeMap<_, _> = self
            .logon_rows()
            .into_iter()
            .filter(|(key, _)| key.target == dev(device))
            .map(|(key, row)| {
                let times = (row.success, row.first_seen, row.last_seen);
                ((key.account, key.date, key.source), times)
            })
            .collect();
        assert_eq!(stored, logons);

        for (account, _) in self.account_rows().into_values() {
            let starts = starts.get(&account);
            let used = self.use_of(account, device);
            assert_eq!(
                used.map(|row| row.first),
                starts.and_then(|starts| starts.first().copied())
            );
            let changes = self.first_uses_of(account, device);
            let is_session = |time| starts.is_some_and(|starts| starts.contains(&time));
            assert!(used.is_none_or(|row| is_session(row.last)));
            assert!(changes.iter().all(|time| is_session(*time)));
            let is_reported = changes.len() == 1;
            // Those within the learning period of the customer are not.
            let is_late = starts.is_some_and(|s| s.iter().all(|time| *time >= LEARNED));
            assert_eq!(is_reported, is_late, "{changes:?}");
        }
    }

    fn use_of(&self, account: Uuid, device: Uuid) -> Option<AccountDeviceRow> {
        let key = account_device_key(CUSTOMER, account, device);
        let mut rows = self.rows_of(DAI_ACCOUNT_DEVICES, CUSTOMER).into_iter();
        let (_, value) = rows.find(|(stored, _)| **stored == *key)?;
        Some(deserialize(&value).unwrap())
    }

    /// Returns the observed times of the changes of a first use of `device` by
    /// `account`.
    fn first_uses_of(&self, account: Uuid, device: Uuid) -> Vec<i64> {
        let changes = self.feed_changes().into_iter();
        let first_use = FeedChange::AccountFirstDevice { account, device };
        let of_pair = changes.filter(|(_, change)| *change == first_use);
        of_pair.map(|(time, _)| time).collect()
    }
}

/// The end of the learning period of the customer and of an account first seen at
/// `m(0)`.
const LEARNED: i64 = NOON + 7 * DAY;

/// Returns four starts as those of [`chain`], from one address, each by the account
/// of `names` at its place.
fn chain_by(first: i64, names: [&'static str; 4]) -> [Rec; 4] {
    let mut recs = chain(first);
    for (rec, name) in recs.iter_mut().zip(names) {
        *rec = Rec {
            remote: None,
            ..rec.by(name)
        };
    }
    recs
}

/// Returns [`hosts`] with endpoint 1 on a device, which is returned too, and with
/// the accounts of `alice` and `bob` first seen at the times given.
fn known_accounts(alice: i64, bob: i64) -> (Fixture, Uuid) {
    let f = hosts();
    f.at_now(NOON, &start(1, alice).by("alice").on(2));
    f.at_now(NOON, &start(2, bob).by("bob").on(2));
    let device = f.on_device(1, NOON);
    (f, device)
}

#[test]
fn a_session_that_is_none_any_longer_leaves_nothing_behind() {
    let first = LEARNED + HOUR;
    // The first is always by the same one: the two are alike.
    for names in 0..8_usize {
        let names = [8, 1, 2, 4].map(|bit| if names & bit == 0 { "alice" } else { "bob" });
        let recs = chain_by(first, names);
        let (f, _) = known_accounts(m(0), m(0));
        for (n, order) in (100..).zip(orders(4)) {
            put_endpoint(&f, n, CUSTOMER);
            let device = f.on_device(n, NOON);
            // One at a time, or all at once.
            for &at in &order {
                f.send_record(&recs[at].on(n), 1, first);
                if n % 2 == 0 {
                    f.apply_records(first);
                }
            }
            f.apply_records(first);
            f.assert_counts_of_sessions(n, device);
        }
        f.assert_consistent();
    }
}

#[test]
fn the_use_of_a_start_that_joins_is_forgotten() {
    let first = LEARNED + HOUR;
    let recs = chain_by(first, ["alice", "alice", "alice", "bob"]);
    let last = recs[3].first;
    for is_merged in [false, true] {
        let (f, device) = known_accounts(m(0), m(0));
        for at in [2, 1, 3] {
            f.at_now(first, &recs[at]);
        }
        let mut bob = f.id_of_account("CORP\\BOB");
        assert_eq!(f.first_uses_of(bob, device), [last]);
        let mut current = device;
        if is_merged {
            // Both ids the change names are old ones when it is taken back.
            let realm = Rec {
                domain: None,
                name: "bob@corp.example",
                ..start(3, m(0)).on(2)
            };
            f.at_now(first, &realm);
            f.map_corp_realm();
            bob = f.id_of_account("BOB@CORP.EXAMPLE");
            current = f.on_device(3, NOON);
            f.merge_two(current, device);
        }
        assert!(f.use_of(bob, current).is_some());
        let others = f.feed_changes().len() - 1;
        f.at_now(first, &recs[0]);
        assert_eq!(f.use_of(bob, current), None);
        assert_eq!(f.feed_changes().len(), others);
        // The next one is the first.
        f.at_now(first, &start(9, last + HOUR).by("bob"));
        assert_eq!(f.first_uses_of(bob, current), [last + HOUR]);
    }
}

/// What else shows that an account used a device.
#[derive(Clone, Copy, Debug)]
enum Other {
    Session,
    Sensor,
    Radius,
}

impl Fixture {
    /// Has `account` use `device`, which endpoint 1 is on, at `time`.
    fn use_by(&self, other: Other, account: Uuid, device: Uuid, time: i64) {
        if matches!(other, Other::Session) {
            return self.at_now(time, &start(9, time).by("bob"));
        }
        let dai = self.dai();
        dai.write(|txn| {
            if matches!(other, Other::Sensor) {
                let key = LogonKey {
                    account,
                    date: date_of(time)?,
                    source: dev(device),
                    target: String::new(),
                    protocol: LogonProtocol::Kerberos.number(),
                };
                let one = Some((LogonOutcome::Success, 1));
                dai.put_logon(txn, CUSTOMER, &key, one, time, time)?;
            } else {
                let row = RadiusAccountRow {
                    end: None,
                    account,
                    end_estimated: false,
                    session: Vec::new(),
                    last: time,
                    inactivity: HOUR,
                    device: Some(device),
                    mac: None,
                    endpoint: None,
                    nas_id: String::new(),
                    nas_port: 0,
                    nas_port_id: String::new(),
                };
                let key = device_account_key(CUSTOMER, device, time, account);
                Dai::put_row(txn, &dai.device_accounts, &key, &row)?;
            }
            let pair = (account, device);
            let change = dai.use_account_device(txn, CUSTOMER, pair, (time, time), time)?;
            dai.append_changes(txn, CUSTOMER, time, time, change.into_iter().collect())
        })
        .unwrap();
    }
}

#[test]
fn a_use_that_something_else_shows_is_kept() {
    let first = LEARNED + HOUR;
    let recs = chain_by(first, ["alice", "alice", "alice", "bob"]);
    let last = recs[3].first;
    for other in [Other::Session, Other::Sensor, Other::Radius] {
        // On the same date, and on a later one.
        for time in [last + HOUR, last + 2 * DAY] {
            // The use of the start is reported, or in the learning period of the
            // account and the other one is not.
            for bob_seen in [m(0), last + 1 - 7 * DAY] {
                for is_other_first in [false, true] {
                    let case = (other, time - last, bob_seen, is_other_first);
                    let (f, device) = known_accounts(m(0), bob_seen);
                    let bob = f.id_of_account("CORP\\BOB");
                    f.at_now(first, &recs[2]);
                    f.at_now(first, &recs[1]);
                    if is_other_first {
                        f.use_by(other, bob, device, time);
                    }
                    f.at_now(first, &recs[3]);
                    if !is_other_first {
                        f.use_by(other, bob, device, time);
                    }
                    assert_eq!(f.use_of(bob, device).unwrap().first, last);
                    f.at_now(first, &recs[0]);
                    let used = AccountDeviceRow {
                        first: time,
                        last: time,
                    };
                    assert_eq!(f.use_of(bob, device), Some(used), "{case:?}");
                    assert_eq!(f.first_uses_of(bob, device), [time], "{case:?}");
                }
            }
        }
    }
}

#[test]
fn an_earlier_use_keeps_its_times_when_a_later_one_is_taken_back() {
    let first = LEARNED + HOUR;
    let recs = chain_by(first, ["alice", "alice", "alice", "bob"]);
    let (f, device) = known_accounts(m(0), m(0));
    let bob = f.id_of_account("CORP\\BOB");
    let old = first - 2 * DAY;
    f.use_by(Other::Session, bob, device, old);
    for at in [2, 1, 3] {
        f.at_now(first, &recs[at]);
    }
    let used = |last| Some(AccountDeviceRow { first: old, last });
    assert_eq!(f.use_of(bob, device), used(recs[3].first));
    let changes = f.feed_changes();
    f.at_now(first, &recs[0]);
    assert_eq!(f.use_of(bob, device), used(old));
    assert_eq!(f.feed_changes(), changes);
}

#[test]
fn a_use_a_split_copied_is_taken_back_from_both_devices() {
    let first = LEARNED + HOUR;
    let recs = chain_by(first, ["alice", "alice", "alice", "bob"]);
    let (f, device) = known_accounts(m(0), m(0));
    let bob = f.id_of_account("CORP\\BOB");
    for at in [2, 1, 3] {
        f.at_now(first, &recs[at]);
    }
    let new = f.on_device(3, NOON);
    let dai = f.dai();
    dai.write(|txn| dai.split_account_devices(txn, CUSTOMER, device, new))
        .unwrap();
    assert!(f.use_of(bob, new).is_some());
    f.at_now(first, &recs[0]);
    assert_eq!((f.use_of(bob, device), f.use_of(bob, new)), (None, None));
    let alice = f.id_of_account(ALICE);
    assert!(f.use_of(alice, device).is_some() && f.use_of(alice, new).is_some());
}

#[test]
fn a_chain_of_linked_starts_without_a_device_leaves_two_logons_out() {
    let recs = chain(NOON);
    let f = hosts();
    let mut expected = 0;
    for (n, order) in (100..).zip(orders(4)) {
        put_endpoint(&f, n, CUSTOMER);
        for &at in &order {
            f.at_now(NOON, &recs[at].on(n));
        }
        expected += 2;
        let left_out: Vec<_> = f.left_out().iter().map(|day| day.count).collect();
        assert_eq!(left_out, [expected], "{order:?}");
    }
    assert_eq!(f.session_rows().len(), 48);
    assert_eq!(f.counted(), []);
}

#[test]
fn a_logon_counted_for_another_start_stays_on_its_device() {
    let recs = chain(NOON);
    let f = hosts();
    let old = f.on_device(1, NOON);
    // Those of `bob` are counted, and one of them for `alice` in the end.
    for at in [2, 1, 3] {
        f.at_now(NOON, &recs[at]);
    }
    let survivor = f.on_device(2, NOON);
    f.merge_two(survivor, old);
    f.at_now(NOON, &recs[0]);
    let (alice, bob) = (f.id_of_account(ALICE), f.id_of_account("CORP\\BOB"));
    let mut counted: Vec<_> = f
        .logon_rows()
        .into_iter()
        .map(|(key, row)| (key.account, key.target, row.success))
        .collect();
    counted.sort_unstable_by_key(|(account, ..)| *account != alice);
    assert_eq!(counted, [(alice, dev(old), 1), (bob, dev(old), 1)]);
}

#[test]
fn network_logons_and_sudo_count_what_their_observations_do() {
    let f = hosts();
    f.on_device(1, NOON);
    let midnight = (NOON / DAY + 1) * DAY;
    let today = date_of(NOON).unwrap();
    // The date is that of the first seen time.
    let first = slot_floor(midnight - 1).unwrap() + NS;
    let logon = network(first, midnight - 1, 5);
    f.at_now(NOON, &logon);
    assert_eq!(f.counted(), [(today, String::new(), 8, 5)]);
    let (_, row) = f.logon_rows().remove(0);
    assert_eq!((row.first_seen, row.last_seen), (first, midnight - 1));
    // The same send again is no other logon, and another send is.
    f.at_now(NOON, &logon);
    assert_eq!(f.counted(), [(today, String::new(), 8, 5)]);
    f.send_record(&logon, 2, NOON);
    f.apply_records(NOON);
    assert_eq!(f.counted(), [(today, String::new(), 8, 10)]);
    assert_eq!(f.session_rows().len(), 0);
    assert_eq!(f.use_count(), 0);
    drop(f);

    // A `sudo` of an account that is not known counts and makes nothing.
    let f = hosts();
    f.on_device(1, NOON);
    f.at_now(NOON, &sudo("root", NOON, 3));
    assert_eq!((f.counted(), f.account_rows().len()), (vec![], 0));
    f.at_now(NOON, &ssh(1, 5, NOON).local().by("root"));
    let account = f.account_rows();
    for (send, rec) in [
        (2, sudo("root", NOON + HOUR, 3)),
        (3, sudo("ROOT", NOON, 2)),
    ] {
        f.send_record(&rec, send, NOON);
        f.apply_records(NOON);
    }
    assert_eq!(
        f.counted(),
        [(today, String::new(), 9, 1), (today, String::new(), 11, 5)]
    );
    assert_eq!(f.account_rows(), account, "neither its times nor its forms");
}

#[test]
fn a_refused_account_makes_no_session_and_ends_none() {
    let f = hosts();
    f.on_device(1, NOON);
    f.at_now(NOON, &start(X, h(10, 0)));
    let before = (f.session_rows(), f.counted());
    // The cap applies from 7 days after the first enabling on.
    let capped = NOON + 7 * DAY;
    let key = super::super::super::observation::endpoint_counter_key(
        CUSTOMER,
        DaiCounterKind::HostAccountsCreated,
        date_of(capped).unwrap(),
        id(1),
    );
    f.put(crate::tables::DAI_COUNTERS, &key, &200_u64);
    f.at_now(capped, &start(X, h(10, 30)).by("new"));
    f.at_now(capped, &network(NOON, NOON, 1).by("new"));
    assert_eq!((f.session_rows(), f.counted()), before);
    let status = f.store.dai_host_collection_status(CUSTOMER, capped);
    assert_eq!(status.unwrap().account_cap_exceeded[0].count, 2);
}

#[test]
fn logons_of_an_endpoint_without_a_device_are_left_out_for_good() {
    let f = hosts();
    let today = date_of(NOON).unwrap();
    assert_eq!(f.left_out(), []);
    f.at_now(NOON, &start(X, h(10, 0)).linked(Y).from(INSIDE));
    f.at_now(NOON, &start(Y, h(10, 0)).linked(X));
    f.at_now(NOON, &network(NOON, NOON, 4));
    f.at_now(NOON + DAY, &ssh(1, 5, h(10, 0)).on(2).local().by("root"));
    f.at_now(NOON + DAY, &sudo("root", NOON, 2).on(2));
    f.at_now(NOON + DAY, &sudo("nobody", NOON, 2).on(2));
    let left_out = [
        DaiDailyCount {
            date: today,
            count: 5,
        },
        DaiDailyCount {
            date: today + 1,
            count: 3,
        },
    ];
    assert_eq!(f.left_out(), left_out);
    assert_eq!(f.session_rows().len(), 2);
    assert_eq!((f.counted(), f.use_count()), (vec![], 0));
    assert_eq!(f.subject_of(1), Some(format!("ip:{INSIDE}")));

    // It gets a device later: what is there stays out, what follows counts.
    f.on_device(1, NOON);
    f.at_now(NOON, &start(X, h(10, 0)).linked(Y).on(1));
    f.at_now(NOON, &end(X, h(10, 30)));
    assert_eq!(f.counted(), []);
    f.at_now(NOON, &start(X, h(11, 0)));
    assert_eq!(f.counted(), [(today, String::new(), 6, 1)]);
    assert_eq!(f.use_count(), 1);
    assert_eq!(f.left_out(), left_out);
    // As long as the other counts per date.
    f.retention(NOON + 30 * DAY);
    assert_eq!(f.left_out(), left_out);
    f.retention(NOON + 31 * DAY);
    assert_eq!(f.left_out(), left_out[1..]);
}

#[test]
fn an_endpoint_that_gets_its_device_during_the_application_has_it() {
    let f = hosts();
    set_before_commit_hook(Box::new(|db| {
        put_on_device_in(&open_dai(db), 1, NOON);
    }));
    f.at_now(NOON, &start(X, NOON));
    assert_eq!((f.counted().len(), f.use_count()), (1, 1));
    assert_eq!(f.left_out(), []);
}

// ---- The remote subject ----

#[test]
fn the_remote_subject_of_a_customer_with_one_site() {
    let f = hosts();
    let bound = m(10);
    f.applied(A, &Lease::ack(bound, INSIDE, 1));
    let device = f.owner(1);
    for (n, rec, expected) in [
        (1, start(X, bound), None),
        (2, start(X, bound).from(INSIDE), Some(dev(device))),
        (
            3,
            start(X, bound - 1).from(INSIDE),
            Some(format!("ip:{INSIDE}")),
        ),
        (
            4,
            start(X, bound).from(OUTSIDE),
            Some(format!("ip:{OUTSIDE}")),
        ),
    ] {
        f.at_now(NOON, &rec.on(n));
        assert_eq!(f.subject_of(n), expected);
    }
    assert_eq!(f.unknown_site_networks(), []);
}

#[test]
fn the_remote_subject_of_a_customer_with_several_sites() {
    let f = hosts();
    let sensors = [B.to_string()];
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &sensors, &[], &(NOON - DAY))
        .unwrap();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // The address has a device at each site.
    f.applied(A, &Lease::ack(m(0), INSIDE, 1));
    f.applied(B, &Lease::ack(m(0), INSIDE, 2));
    let first = |rec: Rec| {
        // Each on an endpoint of its own.
        f.at_now(NOON, &rec);
        f.subject_of(rec.endpoint)
    };
    // Never that of the default site without a row.
    assert_eq!(
        first(start(X, m(1)).from(INSIDE).on(1)),
        Some(format!("ip:{INSIDE}"))
    );
    let unknown = f.unknown_site_networks();
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].network.to_string(), "10.0.0.0/24");
    assert_eq!(unknown[0].addresses, 1);
    f.network_sites(&[
        at_site("10.0.0.0/24", None, &east),
        at_site("10.0.0.0/24", Some(2), &default),
    ]);
    assert_eq!(
        first(start(X, m(1)).from(INSIDE).on(2)),
        Some(dev(f.owner(1)))
    );
    assert_eq!(
        first(start(X, m(1)).from(INSIDE).on(3)),
        Some(dev(f.owner(2)))
    );
    assert_eq!(
        first(start(X, m(1)).from("10.0.0.6").on(4)),
        Some(format!("ip:{east}/10.0.0.6"))
    );
    // It is decided once.
    f.network_sites(&[]);
    assert_eq!(f.subject_of(2), Some(dev(f.owner(1))));
    assert_eq!(f.rows_of(DAI_UNKNOWN_SITE_ADDRESSES, CUSTOMER).len(), 1);
    f.at_now(NOON, &start(9, m(2)).from(OUTSIDE).on(4));
    assert_eq!(f.rows_of(DAI_UNKNOWN_SITE_ADDRESSES, CUSTOMER).len(), 1);
    // A network logon without a site is recorded too.
    f.at_now(NOON, &network(m(1), m(1), 1).from("10.0.1.5"));
    assert_eq!(f.unknown_site_networks().len(), 2);
}

#[test]
fn the_remote_subject_carries_no_site_with_device_identification_off() {
    let f = hosts();
    let sensors = [B.to_string()];
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &sensors, &[], &(NOON - DAY))
        .unwrap();
    f.network_sites(&[at_site("10.0.0.0/24", None, &east)]);
    f.at_now(NOON, &start(X, m(1)).from(INSIDE).on(1));
    f.send_record(&start(X, m(1)).from(INSIDE).on(2), 1, NOON);
    f.update_settings(|update| update.device_account_identification = false);
    f.apply_records(NOON);
    assert_eq!(f.subject_of(1), Some(format!("ip:{east}/{INSIDE}")));
    assert_eq!(f.subject_of(2), Some(format!("ip:{INSIDE}")));
}

#[test]
fn a_network_logon_is_of_the_device_bound_over_its_whole_range() {
    let plain = format!("ip:{INSIDE}");
    // A binding of minutes 6 to 9 and, in some cases, another device's then.
    for (first, last, replaced, covered) in [
        (m(6), m(9) - 1, false, true),
        (m(6), m(9), false, false),
        (m(6) - 1, m(7), false, false),
        (m(8), m(10) - 1, true, false),
        (m(7), m(8), true, true),
    ] {
        let f = hosts();
        f.on_device(1, NOON);
        f.applied(A, &Lease::ack(m(6), INSIDE, 1));
        if replaced {
            f.applied(A, &Lease::ack(m(9), INSIDE, 2));
        } else {
            f.applied(A, &Lease::release(m(9), INSIDE, 1));
        }
        f.at_now(NOON, &network(first, last, 1).from(INSIDE));
        let expected = if covered {
            dev(f.owner(1))
        } else {
            plain.clone()
        };
        assert_eq!(f.counted()[0].1, expected, "{first} {last} {replaced}");
    }
}

// ---- The first use of a device ----

#[test]
fn a_first_session_on_a_device_is_reported_like_a_first_logon() {
    let learned = m(0) + 7 * DAY;
    let f = hosts();
    let (one, two) = (f.on_device(1, NOON), f.on_device(2, NOON));
    // Within the learning periods of the customer and the account.
    f.at_now(NOON, &start(X, m(0)));
    f.at_now(NOON, &start(1, m(0)).by("boss"));
    assert_eq!((f.feed_changes(), f.use_count()), (vec![], 2));
    let (alice, boss) = (f.id_of_account(ALICE), f.id_of_account("CORP\\BOSS"));
    f.store
        .update_dai_account(
            CUSTOMER,
            boss,
            0,
            None,
            Some(DaiOperatorPrivilege::Privileged),
        )
        .unwrap();
    // Before the end of that of the account, and at it.
    f.at_now(learned, &start(2, learned - 1).on(2));
    assert_eq!((f.feed_changes(), f.use_count()), (vec![], 3));
    f.at_now(learned, &start(3, learned).on(2).by("boss"));
    let device = two;
    let privileged = FeedChange::PrivilegedAccountFirstDevice {
        account: boss,
        device,
    };
    assert_eq!(f.feed_changes(), [(learned, privileged.clone())]);
    let three = f.on_device(3, NOON);
    let time = learned + HOUR;
    f.at_now(learned, &start(4, time).on(3));
    let first_use = FeedChange::AccountFirstDevice {
        account: alice,
        device: three,
    };
    assert_eq!(f.feed_changes(), [(learned, privileged), (time, first_use)]);

    // Known pairs, and what records no use.
    let fixed = (f.feed_changes(), f.use_count());
    for rec in [
        start(5, time + 1),
        start(6, time + 2).on(3),
        start(7, time + 3).linked(4).on(3),
        network(time, time, 1).on(3).by("boss"),
        start(8, time).local().on(3),
        start(9, time).by("pc01$").on(3),
        ssh(1, 5, time).local().by("alice").on(3),
        sudo("alice", time, 1).on(3),
    ] {
        f.at_now(learned, &rec);
        assert_eq!((f.feed_changes(), f.use_count()), fixed, "{rec:?}");
    }
    assert_ne!(one, two);
}

#[test]
fn a_second_start_records_no_use() {
    let f = hosts();
    f.on_device(1, NOON);
    f.at_now(NOON, &start(X, NOON).linked(Y));
    f.at_now(NOON, &start(Y, NOON).linked(X).by("other"));
    assert_eq!((f.session_rows().len(), f.use_count()), (1, 1));
    // Its account exists, as that of any logon that started.
    assert_eq!(f.account_rows().len(), 2);
}

#[test]
fn the_learning_period_of_the_customer_reports_no_use() {
    let end_of_learning = NOON - HOUR + 7 * DAY;
    for (time, reported) in [(end_of_learning - 1, 0), (end_of_learning, 1)] {
        let f = hosts();
        f.on_device(1, NOON);
        f.on_device(2, NOON);
        let old = NOON - DAY;
        f.at_now(NOON, &start(X, old));
        f.at_now(NOON, &start(Y, time).on(2));
        assert_eq!((f.feed_changes().len(), f.use_count()), (reported, 2));
    }
}

// ---- Reading network logons ----

#[test]
fn network_logons_of_a_device_are_read_with_their_accounts() {
    let f = hosts();
    let (one, two) = (f.on_device(1, NOON), f.on_device(2, NOON));
    f.on_device(3, NOON);
    let day = |day: i64| NOON - day * DAY;
    f.at_now(NOON, &network(day(0), day(0), 2).by("b"));
    f.at_now(NOON, &network(day(0), day(0), 1).by("a"));
    f.at_now(NOON, &network(day(0), day(0), 1).by("a").from(OUTSIDE));
    f.at_now(NOON, &network(day(1), day(1), 4).by("a").on(2));
    f.at_now(NOON, &network(day(29), day(29), 1).by("a"));
    // Too old, too new, of another protocol, and of another device.
    f.at_now(NOON, &network(day(30), day(30), 1).by("a"));
    f.at_now(NOON, &network(day(-1), day(-1), 1).by("c"));
    f.at_now(NOON, &start(X, day(0)).by("a"));
    f.at_now(NOON, &network(day(0), day(0), 1).by("a").on(3));
    let request = |from, limit| DaiPageRequest {
        from,
        direction: DaiPageDirection::Forward,
        limit,
    };
    let read = |device, request: &DaiPageRequest<DaiDeviceLogonKey>| {
        f.store
            .dai_device_network_logons(CUSTOMER, device, request, NOON)
            .unwrap()
    };
    let everything = |device| read(device, &request(None, 100)).unwrap().rows;
    assert_eq!((everything(one).len(), everything(two).len()), (4, 1));
    f.merge_two(one, two);
    assert_eq!(read(id(77), &request(None, 100)), None);
    let rows = everything(one);
    assert_eq!(everything(two), rows);
    let accounts = f.account_rows();
    let account = |name: &str| accounts[name].0;
    let (a, b) = (account("CORP\\A"), account("CORP\\B"));
    let today = date_of(NOON).unwrap();
    let mut same_day = [(a, 1), (b, 2)];
    same_day.sort_unstable();
    let outside = format!("ip:{OUTSIDE}");
    let mut expected: Vec<(i32, &str, Uuid, u64)> = same_day
        .iter()
        .map(|(account, count)| (today, "", *account, *count))
        .collect();
    expected.extend([
        (today, outside.as_str(), a, 1),
        (today - 1, "", a, 4),
        (today - 29, "", a, 1),
    ]);
    let found: Vec<_> = rows
        .iter()
        .map(|row| {
            let logon = &row.logon;
            (
                logon.key.date,
                logon.key.source.as_str(),
                row.account,
                logon.success,
            )
        })
        .collect();
    assert_eq!(found, expected);
    // In pages, whose cursor ends in the account.
    let mut from = None;
    let mut paged = Vec::new();
    loop {
        let page = read(one, &request(from.take(), 1)).unwrap();
        assert_eq!(page.total, 5);
        from = page.rows.last().map(|row| DaiDeviceLogonKey {
            logon: row.logon.key.clone(),
            account: row.account,
        });
        paged.extend(page.rows);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(paged, rows);
    // Their sessions are apart.
    let sessions = f.device_sessions(one, EVER, NOON);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].key.session, session_hash(&windows(X)).unwrap());
}

#[test]
fn a_remote_subject_is_read_as_the_current_device() {
    let f = hosts();
    f.applied(A, &Lease::ack(m(0), INSIDE, 1));
    f.applied(A, &Lease::ack(m(0), "10.0.0.6", 2));
    let (one, two) = (f.owner(1), f.owner(2));
    f.at_now(NOON, &start(X, m(1)).from(INSIDE));
    f.merge_two(two, one);
    let sessions = f.account_sessions(f.id_of_account(ALICE), EVER);
    assert_eq!(sessions[0].remote_subject, Some(dev(two)));
    assert_eq!(f.subject_of(1), Some(dev(one)));
}

#[test]
fn log_lines_and_errors_hold_no_name_and_no_address() {
    // Nothing of this kind is logged; a missing session of an index row is the
    // one error of the reads.
    let f = hosts();
    f.at_now(NOON, &start(X, m(1)).from(INSIDE));
    let account = f.id_of_account(ALICE);
    let dai = f.dai();
    dai.delete_prefix(&dai.logon_sessions, &customer_key(CUSTOMER))
        .unwrap();
    let error = f
        .store
        .dai_account_sessions(CUSTOMER, account, EVER, &all(), NOON)
        .unwrap_err();
    let text = format!("{error:#}").to_lowercase();
    assert!(!text.contains("alice") && !text.contains(INSIDE), "{text}");
}

impl Fixture {
    /// Puts endpoint `n` on a device of its own unless it is on one.
    fn on_device_if_none(&self, n: u128) {
        let device = self.store.dai_endpoint_device(CUSTOMER, id(n)).unwrap();
        if device.is_none() {
            self.on_device(n, NOON);
        }
    }
}
