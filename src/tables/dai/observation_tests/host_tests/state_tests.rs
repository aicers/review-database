//! Tests of the host state tables: holding the parts of a snapshot, replacing
//! and merging a table, its limits, confirming, reading and counting.

use review_protocol::types::{
    DaiHostConfirmation, DaiHostGroupRow, DaiHostHardwareRow, DaiHostInterfaceRow,
    DaiHostListeningPortRow, DaiHostMemberName, DaiHostOsRow, DaiHostRows as Rows,
    DaiHostSnapshotDigest, DaiHostSoftwareRow, DaiHostTable as Table, DaiHostUserRow,
};

use super::super::super::host_state::{CONFIRMATION_STEP, HOLD_TIME, MAX_ROWS};
use super::*;
use crate::{DaiHostSnapshotOutcome as Outcome, DaiHostState};

/// The longest text a table holds.
const MAX_TEXT: usize = TOO_LONG - 1;
const STATE_FAMILIES: [&str; 3] = [
    super::super::super::super::DAI_HOST_STATE,
    super::super::super::super::DAI_HOST_SNAPSHOTS,
    super::super::super::super::DAI_HOST_SNAPSHOT_PARTS,
];

// ---- Helpers ----

/// Returns a one-part snapshot of a table of [`E1`] of [`CUSTOMER`].
pub(super) fn snapshot(taken_at: i64, hash: &str, partial: bool, rows: Rows) -> DaiHostSnapshot {
    DaiHostSnapshot {
        customer_id: CUSTOMER,
        endpoint: E1,
        taken_at,
        host_name: "ws-21".to_string(),
        content_hash: hash.to_string(),
        partial,
        part: 0,
        part_count: 1,
        rows,
    }
}

/// Returns software rows of the given names and versions, without publisher.
pub(super) fn software(rows: &[(&str, &str)]) -> Rows {
    Rows::Software(
        rows.iter()
            .map(|(name, version)| program(name, Some(version), None))
            .collect(),
    )
}

/// Returns `count` parts of a snapshot with the shared fields of `whole`, each
/// with one software row named after its number.
pub(super) fn split(whole: &DaiHostSnapshot, count: u32) -> Vec<DaiHostSnapshot> {
    (0..count)
        .map(|part| DaiHostSnapshot {
            part,
            part_count: count,
            rows: software(&[(&format!("p{part}"), "1")]),
            ..whole.clone()
        })
        .collect()
}

/// Returns a confirmation of [`CUSTOMER`] of (endpoint, table, time, hash)
/// entries.
pub(super) fn confirm(entries: &[(Uuid, Table, i64, &str)]) -> DaiHostConfirmation {
    DaiHostConfirmation {
        customer_id: CUSTOMER,
        snapshots: entries
            .iter()
            .map(|&(endpoint, table, taken_at, hash)| DaiHostSnapshotDigest {
                endpoint,
                table,
                taken_at,
                content_hash: hash.to_string(),
            })
            .collect(),
    }
}

fn program(name: &str, version: Option<&str>, publisher: Option<&str>) -> DaiHostSoftwareRow {
    DaiHostSoftwareRow {
        name: name.to_string(),
        version: version.map(str::to_string),
        publisher: publisher.map(str::to_string),
    }
}

fn os(name: &str, last_boot: i64) -> DaiHostOsRow {
    DaiHostOsRow {
        name: Some(name.to_string()),
        version: None,
        build: None,
        last_boot: Some(last_boot),
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: None,
        domain_role: None,
    }
}

fn interface(name: &str, address: Option<&str>, up: bool) -> DaiHostInterfaceRow {
    DaiHostInterfaceRow {
        name: name.to_string(),
        r#type: None,
        mac: None,
        up: Some(up),
        address: address.map(ip),
        prefix_len: None,
        dhcp: None,
        default_route: None,
    }
}

fn port(protocol: &str, address: &str, port: u16, process: &str) -> DaiHostListeningPortRow {
    DaiHostListeningPortRow {
        protocol: protocol.to_string(),
        address: ip(address),
        port,
        process_name: Some(process.to_string()),
    }
}

fn user(name: &str, sid: Option<&str>, uid: Option<u32>, enabled: bool) -> DaiHostUserRow {
    DaiHostUserRow {
        name: name.to_string(),
        sid: sid.map(str::to_string),
        uid,
        enabled: Some(enabled),
        privileged: None,
    }
}

fn group(
    name: Option<&str>,
    sid: Option<&str>,
    gid: Option<u32>,
    privileged: bool,
) -> DaiHostGroupRow {
    DaiHostGroupRow {
        name: name.map(str::to_string),
        sid: sid.map(str::to_string),
        gid,
        privileged: Some(privileged),
        members: None,
        member_names: None,
    }
}

/// Returns each table with a row that has every column.
fn full_tables() -> [Rows; 7] {
    let text = |text: &str| Some(text.to_string());
    [
        Rows::Os(vec![DaiHostOsRow {
            name: text("Windows 11"),
            version: text("10.0.26100"),
            build: text("26100.4061"),
            last_boot: Some(-5),
            kernel_release: text("10.0"),
            edition: text("Enterprise"),
            install_time: Some(7),
            domain: text("corp.example"),
            domain_role: text("member"),
        }]),
        Rows::Hardware(vec![DaiHostHardwareRow {
            vendor: text("VMware, Inc."),
            model: text("VMware20,1"),
            r#virtual: Some(true),
        }]),
        Rows::Interface(vec![DaiHostInterfaceRow {
            name: "eth0".to_string(),
            r#type: text("ethernet"),
            mac: Some([0, 0x50, 0x56, 1, 2, 3]),
            up: Some(true),
            address: Some(ip("2001:db8::21")),
            prefix_len: Some(64),
            dhcp: Some(false),
            default_route: Some(true),
        }]),
        Rows::ListeningPort(vec![port("tcp", "0.0.0.0", 22, "sshd")]),
        Rows::Software(vec![program("OpenSSH", Some("9.9"), Some("OpenBSD"))]),
        Rows::User(vec![DaiHostUserRow {
            name: "alice".to_string(),
            sid: text("S-1-5-21-1"),
            uid: Some(1000),
            enabled: Some(false),
            privileged: Some(true),
        }]),
        Rows::Group(vec![DaiHostGroupRow {
            name: text("Administrators"),
            sid: text("S-1-5-32-544"),
            gid: Some(1),
            privileged: Some(true),
            members: Some(vec!["S-1-5-21-1".to_string()]),
            member_names: Some(vec![DaiHostMemberName {
                sid: "S-1-5-21-1".to_string(),
                name: "alice".to_string(),
            }]),
        }]),
    ]
}

/// Returns each table with a row that has only the required columns and, where
/// there are optional ones, one with those empty, zero or false.
fn sparse_tables() -> [Rows; 7] {
    let empty = || Some(String::new());
    [
        Rows::Os(vec![
            DaiHostOsRow {
                name: None,
                last_boot: None,
                ..os("", 0)
            },
            DaiHostOsRow {
                name: empty(),
                version: empty(),
                build: empty(),
                last_boot: Some(0),
                kernel_release: empty(),
                edition: empty(),
                install_time: Some(0),
                domain: empty(),
                domain_role: empty(),
            },
        ]),
        Rows::Hardware(vec![
            DaiHostHardwareRow {
                vendor: None,
                model: None,
                r#virtual: None,
            },
            DaiHostHardwareRow {
                vendor: empty(),
                model: empty(),
                r#virtual: Some(false),
            },
        ]),
        Rows::Interface(vec![
            DaiHostInterfaceRow {
                up: None,
                ..interface("lo", None, false)
            },
            DaiHostInterfaceRow {
                name: String::new(),
                r#type: empty(),
                mac: Some([0; 6]),
                up: Some(false),
                address: Some(ip("::")),
                prefix_len: Some(0),
                dhcp: Some(false),
                default_route: Some(false),
            },
        ]),
        Rows::ListeningPort(vec![
            DaiHostListeningPortRow {
                process_name: None,
                ..port("udp", "::", u16::MAX, "")
            },
            port("", "::", 0, ""),
        ]),
        Rows::Software(vec![
            program("tool", None, None),
            program("", Some(""), Some("")),
        ]),
        Rows::User(vec![
            DaiHostUserRow {
                enabled: None,
                ..user("bob", None, None, false)
            },
            DaiHostUserRow {
                privileged: Some(false),
                ..user("", Some(""), Some(0), false)
            },
        ]),
        Rows::Group(vec![
            DaiHostGroupRow {
                privileged: None,
                ..group(None, None, None, false)
            },
            DaiHostGroupRow {
                members: Some(Vec::new()),
                member_names: Some(Vec::new()),
                ..group(Some(""), Some(""), Some(0), false)
            },
        ]),
    ]
}

/// Returns each table without a row.
fn empty_tables() -> [Rows; 7] {
    [
        Rows::Os(Vec::new()),
        Rows::Hardware(Vec::new()),
        Rows::Interface(Vec::new()),
        Rows::ListeningPort(Vec::new()),
        Rows::Software(Vec::new()),
        Rows::User(Vec::new()),
        Rows::Group(Vec::new()),
    ]
}

/// Returns software rows named `prefix` and a number of `range`.
fn programs(prefix: &str, range: std::ops::Range<usize>) -> Vec<DaiHostSoftwareRow> {
    range
        .map(|n| program(&format!("{prefix}{n}"), None, None))
        .collect()
}

impl Fixture {
    pub(super) fn store_snapshot(&self, snapshot: &DaiHostSnapshot, now: i64) -> Outcome {
        self.store.store_dai_host_snapshot(snapshot, now).unwrap()
    }

    fn state(&self, endpoint: Uuid, table: Table) -> Option<DaiHostState> {
        self.store
            .dai_host_state(CUSTOMER, endpoint, table)
            .unwrap()
    }

    /// Returns the stored software table of [`E1`].
    fn installed(&self) -> DaiHostState {
        self.state(E1, Table::Software).expect("it is stored")
    }

    /// Returns the (name, version) of the stored software of [`E1`], in the
    /// order of the name.
    fn versions(&self) -> Vec<(String, String)> {
        let Rows::Software(rows) = self.installed().rows else {
            panic!("not the software table");
        };
        let mut versions: Vec<_> = rows
            .into_iter()
            .map(|row| (row.name, row.version.unwrap_or_default()))
            .collect();
        versions.sort_unstable();
        versions
    }

    fn confirm(&self, entries: &[(Uuid, Table, i64, &str)]) -> Vec<(Uuid, Table)> {
        let now = entries
            .iter()
            .map(|entry| entry.2)
            .max()
            .unwrap_or_default();
        self.store
            .confirm_dai_host_snapshots(&confirm(entries), now)
            .unwrap()
            .into_iter()
            .map(|id| (id.endpoint, id.table))
            .collect()
    }

    fn state_dump(&self) -> Vec<Vec<RawRow>> {
        STATE_FAMILIES
            .iter()
            .map(|family| self.rows(family))
            .collect()
    }

    /// Returns the numbers of held sets and held parts.
    fn held(&self) -> (usize, usize) {
        let [_, sets, parts] = STATE_FAMILIES.map(|family| self.rows(family).len());
        (sets, parts)
    }

    /// Stores `stored` and then `partial`, a partial snapshot of the same
    /// table, and returns the rows stored in the end.
    fn merged(&self, stored: Rows, partial: Rows) -> Rows {
        let table = stored.table();
        let now = self.state(E1, table).map_or(at(0), |s| s.taken_at + MINUTE);
        let complete = snapshot(now, "h1", false, stored.clone());
        assert_eq!(self.store_snapshot(&complete, now), Outcome::Stored);
        let state = self.state(E1, table).unwrap();
        assert_eq!((state.rows, state.partial), (stored, false));
        let partial = snapshot(now + MINUTE, "h2", true, partial);
        assert_eq!(self.store_snapshot(&partial, now), Outcome::Stored);
        let state = self.state(E1, table).unwrap();
        assert!(state.partial);
        state.rows
    }
}

// ---- Round trips ----

#[test]
fn each_table_is_read_back_as_it_was_sent() {
    let f = host_setup();
    for (n, tables) in [full_tables(), sparse_tables(), empty_tables()]
        .into_iter()
        .enumerate()
    {
        for partial in [false, true] {
            // Merged tables have tests of their own.
            let f = if partial { cleared(&f) } else { &f };
            for rows in tables.clone() {
                let table = rows.table();
                let taken_at = at(i64::try_from(n).unwrap());
                let sent = snapshot(taken_at, "h", partial, rows.clone());
                let other = f.state(E2, table);
                assert_eq!(f.store_snapshot(&sent, at(5)), Outcome::Stored);
                assert_eq!(
                    f.state(E1, table),
                    Some(DaiHostState {
                        taken_at,
                        confirmed_at: taken_at,
                        host_name: "ws-21".to_string(),
                        content_hash: "h".to_string(),
                        partial,
                        rows,
                    })
                );
                assert_eq!(f.state(E2, table), other);
            }
            assert_eq!(f.held(), (0, 0));
        }
    }
}

/// Clears the state tables of `f` and returns it, so that a partial snapshot
/// finds none.
fn cleared(f: &Fixture) -> &Fixture {
    for family in STATE_FAMILIES {
        let map = Map::open(f.store.states.db(), family).unwrap();
        f.dai().delete_prefix(&map, &[]).unwrap();
    }
    f
}

#[test]
fn a_table_never_received_is_not_an_empty_one() {
    let f = host_setup();
    f.store_snapshot(&snapshot(at(0), "h", false, software(&[])), at(0));
    assert_eq!(f.installed().rows, software(&[]));
    assert!(!f.installed().partial);
    assert_eq!(f.state(E1, Table::User), None);
    assert_eq!(f.state(E2, Table::Software), None);
    assert_eq!(f.state(UNKNOWN, Table::Software), None);
    // An endpoint's table is its customer's only.
    assert_eq!(
        f.store.dai_host_state(OTHER, E1, Table::Software).unwrap(),
        None
    );
}

// ---- Parts ----

#[test]
fn the_table_changes_only_with_the_last_missing_part_in_any_order() {
    let f = host_setup();
    f.store_snapshot(
        &snapshot(at(0), "h0", false, software(&[("old", "1")])),
        at(0),
    );
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for (n, order) in (1..).zip(orders) {
        let before = f.installed();
        let hash = format!("h{n}");
        let parts = split(&snapshot(at(n), &hash, false, software(&[])), 3);
        for (sent, part) in order.into_iter().enumerate() {
            let last = sent == 2;
            let expected = if last {
                Outcome::Stored
            } else {
                Outcome::Staged
            };
            assert_eq!(f.store_snapshot(&parts[part], at(n)), expected);
            if !last {
                assert_eq!(f.installed(), before);
                assert_eq!(f.held(), (1, sent + 1));
            }
        }
        let stored = f.installed();
        // In the order of the parts, however they came.
        assert_eq!(
            stored.rows,
            software(&[("p0", "1"), ("p1", "1"), ("p2", "1")])
        );
        assert_eq!((stored.taken_at, stored.content_hash), (at(n), hash));
        assert_eq!(f.held(), (0, 0));
    }
}

#[test]
fn a_repeated_part_replaces_the_held_one() {
    let f = host_setup();
    let mut parts = split(&snapshot(at(0), "h", false, software(&[])), 2);
    assert_eq!(f.store_snapshot(&parts[0], at(0)), Outcome::Staged);
    parts[0].rows = software(&[("again", "2")]);
    assert_eq!(f.store_snapshot(&parts[0], at(1)), Outcome::Staged);
    assert_eq!(f.held(), (1, 1));
    assert_eq!(f.store_snapshot(&parts[1], at(2)), Outcome::Stored);
    assert_eq!(f.installed().rows, software(&[("again", "2"), ("p1", "1")]));
}

#[test]
fn a_part_that_disagrees_starts_a_new_set() {
    let changes: [fn(&mut DaiHostSnapshot); 4] = [
        |part| part.host_name = "ws-22".to_string(),
        |part| part.content_hash = "other".to_string(),
        |part| part.partial = true,
        |part| part.part_count = 4,
    ];
    let f = host_setup();
    for (n, change) in (0..).zip(changes) {
        let first = split(&snapshot(at(n), "h", false, software(&[])), 3);
        for part in &first[..2] {
            assert_eq!(f.store_snapshot(part, at(n)), Outcome::Staged);
        }
        let mut second = first.clone();
        second.iter_mut().for_each(change);
        assert_eq!(f.store_snapshot(&second[2], at(n)), Outcome::Staged);
        // Only the part that disagreed is held, so the parts 0 and 1 of the
        // new set are missing.
        assert_eq!(f.held(), (1, 1));
        assert_eq!(f.store_snapshot(&second[1], at(n)), Outcome::Staged);
        assert_eq!(f.held(), (1, 2));
        // And back again, with one part missing still.
        assert_eq!(f.store_snapshot(&first[0], at(n)), Outcome::Staged);
        assert_eq!(f.held(), (1, 1));
        for (part, outcome) in [(1, Outcome::Staged), (2, Outcome::Stored)] {
            assert_eq!(f.store_snapshot(&first[part], at(n)), outcome);
        }
        assert_eq!(f.installed().taken_at, at(n));
    }
    // A single part that disagrees is a whole set.
    let held = split(&snapshot(at(9), "h", false, software(&[])), 2);
    f.store_snapshot(&held[0], at(9));
    let whole = snapshot(at(9), "h", false, software(&[("whole", "1")]));
    assert_eq!(f.store_snapshot(&whole, at(9)), Outcome::Stored);
    assert_eq!(f.held(), (0, 0));
    assert_eq!(f.installed().rows, whole.rows);
}

#[test]
fn snapshots_of_different_times_endpoints_and_tables_are_held_apart() {
    let f = host_setup();
    let earlier = split(&snapshot(at(1), "h1", false, software(&[])), 2);
    let later = split(&snapshot(at(2), "h2", false, software(&[])), 2);
    let elsewhere = split(
        &DaiHostSnapshot {
            endpoint: E2,
            ..snapshot(at(1), "h1", false, software(&[]))
        },
        2,
    );
    let users = DaiHostSnapshot {
        rows: Rows::User(Vec::new()),
        ..earlier[0].clone()
    };
    for part in [&earlier[0], &later[0], &elsewhere[0], &users] {
        assert_eq!(f.store_snapshot(part, at(2)), Outcome::Staged);
    }
    assert_eq!(f.held(), (4, 4));
    assert_eq!(f.store_snapshot(&earlier[1], at(3)), Outcome::Stored);
    assert_eq!(f.installed().taken_at, at(1));
    assert_eq!(f.store_snapshot(&later[1], at(3)), Outcome::Stored);
    assert_eq!(f.installed().taken_at, at(2));
    assert_eq!(f.state(E2, Table::Software), None);
    assert_eq!(f.state(E1, Table::User), None);
    assert_eq!(f.held(), (2, 2));
}

#[test]
fn a_part_more_than_10_minutes_after_the_first_never_completes_the_set() {
    assert_eq!(HOLD_TIME, 10 * MINUTE);
    let f = host_setup();
    let first = at(0);
    let parts = split(&snapshot(at(0), "h", false, software(&[])), 3);
    assert_eq!(f.store_snapshot(&parts[0], first), Outcome::Staged);
    // The time counts from the first part, not from the latest.
    assert_eq!(f.store_snapshot(&parts[1], at(9)), Outcome::Staged);
    let late = first + HOLD_TIME + 1;
    assert_eq!(f.store_snapshot(&parts[2], late), Outcome::Staged);
    assert_eq!(f.state(E1, Table::Software), None);
    assert_eq!(f.held(), (1, 1));
    // The late part is the first of a new set, which has its own 10 minutes.
    assert_eq!(f.store_snapshot(&parts[0], late + 1), Outcome::Staged);
    assert_eq!(
        f.store_snapshot(&parts[1], late + HOLD_TIME),
        Outcome::Stored
    );
    assert_eq!(f.held(), (0, 0));
}

#[test]
fn held_parts_survive_a_restart() {
    let permit = acquire_db_permit();
    let data = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let parts = split(&snapshot(at(1), "h1", false, software(&[])), 2);
    let store = Store::new(data.path(), backup.path(), None).unwrap();
    populate(&store, at(-60));
    let f = Fixture {
        store,
        _permit: permit,
        _dirs: (data, backup),
    };
    put_endpoint(&f, E1, CUSTOMER);
    f.store_snapshot(
        &snapshot(at(0), "h0", false, software(&[("old", "1")])),
        at(0),
    );
    assert_eq!(f.store_snapshot(&parts[1], at(1)), Outcome::Staged);
    let Fixture {
        store,
        _permit: permit,
        _dirs: (data, backup),
    } = f;
    drop(store);

    let store = Store::new(data.path(), backup.path(), None).unwrap();
    let f = Fixture {
        store,
        _permit: permit,
        _dirs: (data, backup),
    };
    assert_eq!(f.installed().rows, software(&[("old", "1")]));
    assert_eq!(f.store_snapshot(&parts[0], at(2)), Outcome::Stored);
    assert_eq!(f.installed().rows, software(&[("p0", "1"), ("p1", "1")]));
}

#[test]
fn an_invalid_part_number_is_a_typed_error() {
    let f = host_setup();
    for (part, part_count, expected) in [
        (0, 0, DaiBatchError::ZeroPartCount),
        (
            1,
            1,
            DaiBatchError::PartOutOfRange {
                part: 1,
                part_count: 1,
            },
        ),
        (
            3,
            2,
            DaiBatchError::PartOutOfRange {
                part: 3,
                part_count: 2,
            },
        ),
    ] {
        let sent = DaiHostSnapshot {
            part,
            part_count,
            ..snapshot(at(0), "h", false, software(&[]))
        };
        let err = f.store.store_dai_host_snapshot(&sent, at(0)).unwrap_err();
        assert_eq!(batch_error(&err), &expected);
    }
    assert!(f.state_dump().iter().all(Vec::is_empty));
}

#[test]
fn two_parts_stored_at_once_complete_the_snapshot() {
    let f = host_setup();
    let parts = split(&snapshot(at(0), "h", false, software(&[])), 2);
    let raced = parts[1].clone();
    set_before_commit_hook(Box::new(move |db| {
        let dai = Dai::open(db).unwrap();
        assert_eq!(
            dai.store_host_snapshot(&raced, at(0)).unwrap(),
            Outcome::Staged
        );
    }));
    assert_eq!(f.store_snapshot(&parts[0], at(0)), Outcome::Stored);
    assert_eq!(f.installed().rows, software(&[("p0", "1"), ("p1", "1")]));
    assert_eq!(f.held(), (0, 0));
}

// ---- Order ----

#[test]
fn a_snapshot_is_ordered_by_the_time_it_was_taken() {
    let f = host_setup();
    let stored = snapshot(at(5), "h", false, software(&[("a", "1")]));
    f.store_snapshot(&stored, at(5));
    let before = f.state_dump();
    // An earlier one, with the same or another hash, whole or in parts.
    for hash in ["h", "other"] {
        let earlier = snapshot(at(5) - 1, hash, false, software(&[("b", "1")]));
        assert_eq!(f.store_snapshot(&earlier, at(6)), Outcome::Refused);
        assert_eq!(
            f.store_snapshot(&split(&earlier, 2)[0], at(6)),
            Outcome::Refused
        );
    }
    // The stored one again, whole or in parts.
    assert_eq!(f.store_snapshot(&stored, at(6)), Outcome::Stored);
    assert_eq!(
        f.store_snapshot(&split(&stored, 2)[1], at(6)),
        Outcome::Stored
    );
    assert_eq!(f.state_dump(), before);
    // Another one of the same time, then a later one with the same hash.
    let same_time = snapshot(at(5), "h2", false, software(&[("c", "1")]));
    assert_eq!(f.store_snapshot(&same_time, at(6)), Outcome::Stored);
    assert_eq!(f.installed().rows, same_time.rows);
    let later = snapshot(at(6), "h2", false, software(&[("d", "1")]));
    assert_eq!(f.store_snapshot(&later, at(6)), Outcome::Stored);
    assert_eq!(f.installed().rows, later.rows);
    let last = snapshot(at(7), "h3", false, software(&[("e", "1")]));
    assert_eq!(f.store_snapshot(&last, at(7)), Outcome::Stored);
    assert_eq!(f.installed().rows, last.rows);
}

#[test]
fn a_held_snapshot_is_refused_once_a_newer_one_is_stored() {
    let f = host_setup();
    let parts = split(&snapshot(at(1), "h1", false, software(&[])), 2);
    assert_eq!(f.store_snapshot(&parts[0], at(1)), Outcome::Staged);
    f.store_snapshot(
        &snapshot(at(2), "h2", false, software(&[("new", "1")])),
        at(2),
    );
    let before = f.state_dump();
    assert_eq!(f.store_snapshot(&parts[1], at(3)), Outcome::Refused);
    assert_eq!(f.state_dump(), before);
}

#[test]
fn a_new_boot_time_under_the_same_hash_is_stored() {
    let f = host_setup();
    let booted = |taken_at, boot| snapshot(taken_at, "h", false, Rows::Os(vec![os("linux", boot)]));
    f.store_snapshot(&booted(at(0), 1), at(0));
    assert_eq!(f.store_snapshot(&booted(at(1), 2), at(1)), Outcome::Stored);
    let state = f.state(E1, Table::Os).unwrap();
    assert_eq!(state.rows, Rows::Os(vec![os("linux", 2)]));
    assert_eq!((state.taken_at, state.confirmed_at), (at(1), at(1)));
}

#[test]
fn a_snapshot_moves_the_confirmed_time_back_only_with_another_hash() {
    let f = host_setup();
    let table = |taken_at, hash| snapshot(taken_at, hash, false, software(&[]));
    f.store_snapshot(&table(at(0), "h"), at(0));
    f.confirm(&[(E1, Table::Software, at(120), "h")]);
    assert_eq!(f.installed().confirmed_at, at(120));
    f.store_snapshot(&table(at(60), "h"), at(121));
    let state = f.installed();
    assert_eq!((state.taken_at, state.confirmed_at), (at(60), at(120)));
    f.store_snapshot(&table(at(90), "h2"), at(121));
    assert_eq!(f.installed().confirmed_at, at(90));
}

// ---- Partial snapshots ----

#[test]
fn a_partial_snapshot_replaces_the_single_row_of_os_and_hardware() {
    let f = host_setup();
    let hardware = |model: &str| {
        Rows::Hardware(vec![DaiHostHardwareRow {
            vendor: None,
            model: Some(model.to_string()),
            r#virtual: None,
        }])
    };
    let system = |name: &str| Rows::Os(vec![os(name, 0)]);
    assert_eq!(f.merged(system("a"), system("b")), system("b"));
    assert_eq!(f.merged(hardware("a"), hardware("b")), hardware("b"));
    assert_eq!(f.merged(system("a"), Rows::Os(Vec::new())), system("a"));
    assert_eq!(
        f.merged(hardware("a"), Rows::Hardware(Vec::new())),
        hardware("a")
    );
}

/// For each table: a changed row, a new row, a row that is missing, and rows
/// that differ from a sent one in one key column only, an absent one included.
#[test]
fn a_partial_snapshot_replaces_the_rows_whose_key_it_contains() {
    let f = host_setup();
    assert_eq!(
        f.merged(
            Rows::Interface(vec![
                interface("eth0", Some("10.0.0.1"), true),
                interface("eth0", Some("10.0.0.2"), true),
                interface("eth0", None, true),
                interface("eth1", None, true),
                interface("eth1", Some("10.0.0.1"), true),
            ]),
            Rows::Interface(vec![
                interface("eth0", Some("10.0.0.1"), false),
                interface("eth1", None, false),
                interface("eth2", None, false),
            ]),
        ),
        Rows::Interface(vec![
            interface("eth0", Some("10.0.0.1"), false),
            interface("eth1", None, false),
            interface("eth2", None, false),
            interface("eth0", Some("10.0.0.2"), true),
            interface("eth0", None, true),
            interface("eth1", Some("10.0.0.1"), true),
        ])
    );
    assert_eq!(
        f.merged(
            Rows::ListeningPort(vec![
                port("tcp", "::", 22, "old"),
                port("udp", "::", 22, "old"),
                port("tcp", "0.0.0.0", 22, "old"),
                port("tcp", "::", 23, "old"),
            ]),
            Rows::ListeningPort(vec![
                port("tcp", "::", 22, "new"),
                port("tcp", "::", 80, "new"),
            ]),
        ),
        Rows::ListeningPort(vec![
            port("tcp", "::", 22, "new"),
            port("tcp", "::", 80, "new"),
            port("udp", "::", 22, "old"),
            port("tcp", "0.0.0.0", 22, "old"),
            port("tcp", "::", 23, "old"),
        ])
    );
    // A program that only changed its version is one row afterwards.
    assert_eq!(
        f.merged(
            Rows::Software(vec![
                program("a", Some("1"), Some("x")),
                program("a", Some("1"), Some("y")),
                program("a", Some("1"), None),
                program("a", Some("1"), Some("")),
                program("b", Some("1"), None),
            ]),
            Rows::Software(vec![
                program("a", Some("2"), Some("x")),
                program("a", Some("2"), None),
                program("c", Some("2"), None),
            ]),
        ),
        Rows::Software(vec![
            program("a", Some("2"), Some("x")),
            program("a", Some("2"), None),
            program("c", Some("2"), None),
            program("a", Some("1"), Some("y")),
            program("a", Some("1"), Some("")),
            program("b", Some("1"), None),
        ])
    );
}

#[test]
fn users_and_groups_are_replaced_by_their_id_or_else_their_name() {
    let f = host_setup();
    assert_eq!(
        f.merged(
            Rows::User(vec![
                user("old name", Some("S-1"), None, true),
                user("same", Some("S-2"), None, true),
                user("old name", None, Some(1), true),
                user("same", None, Some(2), true),
                user("same", None, None, true),
                user("other", None, None, true),
            ]),
            Rows::User(vec![
                user("renamed", Some("S-1"), None, false),
                user("renamed", None, Some(1), false),
                user("same", None, None, false),
                user("new", None, None, false),
            ]),
        ),
        Rows::User(vec![
            user("renamed", Some("S-1"), None, false),
            user("renamed", None, Some(1), false),
            user("same", None, None, false),
            user("new", None, None, false),
            user("same", Some("S-2"), None, true),
            user("same", None, Some(2), true),
            user("other", None, None, true),
        ])
    );
    assert_eq!(
        f.merged(
            Rows::Group(vec![
                group(Some("old name"), Some("S-1"), None, true),
                group(None, None, Some(1), true),
                group(Some("same"), None, Some(2), true),
                group(Some("same"), None, None, true),
                group(Some(""), None, None, true),
                group(None, None, None, true),
            ]),
            Rows::Group(vec![
                group(Some("renamed"), Some("S-1"), None, false),
                group(Some("renamed"), None, Some(1), false),
                group(Some("same"), None, None, false),
                group(None, None, None, false),
            ]),
        ),
        Rows::Group(vec![
            group(Some("renamed"), Some("S-1"), None, false),
            group(Some("renamed"), None, Some(1), false),
            group(Some("same"), None, None, false),
            group(None, None, None, false),
            group(Some("same"), None, Some(2), true),
            group(Some(""), None, None, true),
        ])
    );
}

#[test]
fn rows_with_one_key_are_all_stored_and_replaced_together() {
    let f = host_setup();
    let twice = software(&[("a", "1"), ("a", "2"), ("b", "1")]);
    assert_eq!(
        f.merged(twice, software(&[("a", "3"), ("a", "4")])),
        software(&[("a", "3"), ("a", "4"), ("b", "1")])
    );
}

#[test]
fn a_complete_snapshot_ends_a_partial_table() {
    let f = host_setup();
    let sent = |minute, partial, rows| {
        let hash = format!("h{minute}");
        f.store_snapshot(&snapshot(at(minute), &hash, partial, rows), at(minute))
    };
    // A partial one as the first is stored as such.
    sent(0, true, software(&[("a", "1")]));
    let state = f.installed();
    assert_eq!((state.partial, state.rows), (true, software(&[("a", "1")])));
    // An empty partial one removes nothing.
    sent(1, true, software(&[]));
    let state = f.installed();
    assert_eq!((state.partial, state.rows), (true, software(&[("a", "1")])));
    assert_eq!((state.taken_at, state.content_hash.as_str()), (at(1), "h1"));
    sent(2, false, software(&[("b", "1")]));
    let state = f.installed();
    assert_eq!(
        (state.partial, state.rows),
        (false, software(&[("b", "1")]))
    );
}

#[test]
fn a_partial_snapshot_in_parts_is_merged_as_a_whole() {
    let f = host_setup();
    let stored = software(&[("p0", "0"), ("p1", "0"), ("kept", "0")]);
    f.store_snapshot(&snapshot(at(0), "h0", false, stored), at(0));
    for part in split(&snapshot(at(1), "h1", true, software(&[])), 2) {
        f.store_snapshot(&part, at(1));
    }
    assert_eq!(
        f.installed().rows,
        software(&[("p0", "1"), ("p1", "1"), ("kept", "0")])
    );
}

// ---- Limits ----

#[test]
fn a_table_holds_at_most_5000_rows() {
    assert_eq!(MAX_ROWS, 5_000);
    let f = host_setup();
    let sent = |minute, partial, rows: &[DaiHostSoftwareRow]| {
        let rows = Rows::Software(rows.to_vec());
        f.store_snapshot(&snapshot(at(minute), "h", partial, rows), at(minute));
        f.installed()
    };
    let rows = programs("a", 0..MAX_ROWS + 1);
    let state = sent(0, false, &rows[..MAX_ROWS]);
    assert_eq!(state.rows, Rows::Software(rows[..MAX_ROWS].to_vec()));
    assert!(!state.partial);
    let state = sent(1, false, &rows);
    assert_eq!(state.rows, Rows::Software(rows[..MAX_ROWS].to_vec()));
    assert!(state.partial);
    // Sent as complete, the next one leaves only its own rows although the
    // limit made the stored table partial.
    let state = sent(2, false, &rows[..1]);
    assert_eq!(state.rows, Rows::Software(rows[..1].to_vec()));
    assert!(!state.partial);

    // Through merging, the kept rows are left out first.
    sent(3, false, &rows[..MAX_ROWS - 1]);
    let new = programs("b", 0..1);
    let state = sent(4, true, &new);
    let full = [&new, &rows[..MAX_ROWS - 1]].concat();
    assert_eq!(state.rows, Rows::Software(full.clone()));
    let newer = programs("c", 0..2);
    let state = sent(5, true, &newer);
    let expected = [&newer, &full[..MAX_ROWS - 2]].concat();
    assert_eq!(state.rows, Rows::Software(expected));
    assert!(state.partial);
}

#[test]
fn a_long_text_is_cut_at_a_character_boundary() {
    let f = host_setup();
    let sent = |minute, name: String| {
        let rows = Rows::Software(vec![program(&name, None, None)]);
        f.store_snapshot(&snapshot(at(minute), "h", false, rows), at(minute));
        let state = f.installed();
        let Rows::Software(rows) = state.rows else {
            panic!("not the software table");
        };
        (rows[0].name.clone(), state.partial)
    };
    let fits = "a".repeat(MAX_TEXT);
    assert_eq!(sent(0, fits.clone()), (fits.clone(), false));
    assert_eq!(sent(1, "a".repeat(TOO_LONG)), (fits, true));
    // The limit is inside the 3 bytes of the last character.
    let start = "a".repeat(MAX_TEXT - 1);
    assert_eq!(sent(2, format!("{start}한")), (start, true));
}

/// Returns `rows` with every text replaced by one of `len` bytes.
fn with_texts(rows: Rows, len: usize) -> Rows {
    let long = || "x".repeat(len);
    let some = || Some(long());
    match rows {
        Rows::Os(rows) => Rows::Os(
            rows.into_iter()
                .map(|row| DaiHostOsRow {
                    name: some(),
                    version: some(),
                    build: some(),
                    kernel_release: some(),
                    edition: some(),
                    domain: some(),
                    domain_role: some(),
                    ..row
                })
                .collect(),
        ),
        Rows::Hardware(rows) => Rows::Hardware(
            rows.into_iter()
                .map(|row| DaiHostHardwareRow {
                    vendor: some(),
                    model: some(),
                    ..row
                })
                .collect(),
        ),
        Rows::Interface(rows) => Rows::Interface(
            rows.into_iter()
                .map(|row| DaiHostInterfaceRow {
                    name: long(),
                    r#type: some(),
                    ..row
                })
                .collect(),
        ),
        Rows::ListeningPort(rows) => Rows::ListeningPort(
            rows.into_iter()
                .map(|row| DaiHostListeningPortRow {
                    protocol: long(),
                    process_name: some(),
                    ..row
                })
                .collect(),
        ),
        Rows::Software(rows) => Rows::Software(
            rows.into_iter()
                .map(|_| DaiHostSoftwareRow {
                    name: long(),
                    version: some(),
                    publisher: some(),
                })
                .collect(),
        ),
        Rows::User(rows) => Rows::User(
            rows.into_iter()
                .map(|row| DaiHostUserRow {
                    name: long(),
                    sid: some(),
                    ..row
                })
                .collect(),
        ),
        Rows::Group(rows) => Rows::Group(
            rows.into_iter()
                .map(|row| DaiHostGroupRow {
                    name: some(),
                    sid: some(),
                    members: Some(vec![long(), long()]),
                    member_names: Some(vec![DaiHostMemberName {
                        sid: long(),
                        name: long(),
                    }]),
                    ..row
                })
                .collect(),
        ),
    }
}

#[test]
fn every_text_column_is_cut_and_the_content_hash_is_not() {
    let f = host_setup();
    let hash = "h".repeat(TOO_LONG);
    for rows in full_tables() {
        let table = rows.table();
        for (minute, len, partial) in [(0, MAX_TEXT, false), (1, TOO_LONG, true)] {
            let sent = snapshot(at(minute), &hash, false, with_texts(rows.clone(), len));
            f.store_snapshot(&sent, at(minute));
            let state = f.state(E1, table).unwrap();
            assert_eq!(state.rows, with_texts(rows.clone(), MAX_TEXT));
            assert_eq!((state.partial, &state.content_hash), (partial, &hash));
        }
        assert_eq!(f.confirm(&[(E1, table, at(200), &hash)]), []);
    }
    // The host name is a text of the table too.
    let mut sent = snapshot(at(2), "h", false, software(&[]));
    sent.host_name = "n".repeat(TOO_LONG);
    f.store_snapshot(&sent, at(2));
    assert_eq!(f.installed().host_name, "n".repeat(MAX_TEXT));
    assert!(f.installed().partial);
}

#[test]
fn a_cut_key_column_still_replaces_its_row() {
    let f = host_setup();
    let long = "a".repeat(TOO_LONG);
    for (minute, version) in [(0, "1"), (1, "2"), (2, "3")] {
        let rows = software(&[(&long, version)]);
        f.store_snapshot(&snapshot(at(minute), "h", true, rows), at(minute));
        assert_eq!(f.versions(), [("a".repeat(MAX_TEXT), version.to_string())]);
    }
}

#[test]
fn a_table_over_a_limit_is_confirmed_by_its_hash() {
    let f = host_setup();
    let rows = Rows::Software(programs("a", 0..MAX_ROWS + 1));
    f.store_snapshot(&snapshot(at(0), "h", false, rows), at(0));
    assert_eq!(f.confirm(&[(E1, Table::Software, at(61), "h")]), []);
    let state = f.installed();
    assert_eq!((state.confirmed_at, state.partial), (at(61), true));
}

// ---- Confirmations ----

#[test]
fn a_confirmation_returns_the_tables_to_be_sent_in_full() {
    let f = host_setup();
    for (endpoint, rows) in [
        (E1, software(&[])),
        (E1, Rows::User(Vec::new())),
        (E1, Rows::Os(Vec::new())),
        (E2, software(&[])),
    ] {
        let mut sent = snapshot(at(10), "h", rows.table() == Table::Os, rows);
        sent.endpoint = endpoint;
        f.store_snapshot(&sent, at(10));
    }
    let mut theirs = snapshot(at(10), "h", false, software(&[]));
    (theirs.customer_id, theirs.endpoint) = (OTHER, E3);
    assert_eq!(f.store_snapshot(&theirs, at(10)), Outcome::Stored);

    let late = at(100);
    let need_full = f.confirm(&[
        (E1, Table::User, late, "other"),
        (E1, Table::Software, late, "h"),
        (E1, Table::Os, late, "h"),
        // Earlier than the stored one, whatever the hash.
        (E2, Table::Software, at(9), "other"),
        (E2, Table::Software, at(9), "h"),
        // Never received.
        (E2, Table::Group, late, "h"),
        // Twice.
        (E1, Table::User, late + 1, "another"),
        (E2, Table::Group, late, "h"),
        // Refused as snapshots.
        (E3, Table::Software, late, "other"),
        (E3, Table::User, late, "h"),
        (UNKNOWN, Table::Software, late, "h"),
        // At the time of the stored one.
        (E2, Table::Software, at(10), "other"),
    ]);
    assert_eq!(
        need_full,
        [(E1, Table::User), (E2, Table::Group), (E2, Table::Software)]
    );
    let confirmed = |endpoint, table| f.state(endpoint, table).unwrap().confirmed_at;
    assert_eq!(confirmed(E1, Table::Software), late);
    assert_eq!(confirmed(E1, Table::Os), late);
    assert_eq!(confirmed(E1, Table::User), at(10));
    assert_eq!(confirmed(E2, Table::Software), at(10));
    // A confirmation changes nothing else.
    let state = f.state(E1, Table::Os).unwrap();
    assert_eq!((state.taken_at, state.partial), (at(10), true));
    assert!(!f.installed().partial);
    let theirs = f.store.dai_host_state(OTHER, E3, Table::Software).unwrap();
    assert_eq!(theirs.unwrap().confirmed_at, at(10));
    assert_eq!(f.confirm(&[]), []);
}

#[test]
fn a_confirmation_is_written_only_when_more_than_1_hour_later() {
    assert_eq!(CONFIRMATION_STEP, HOUR);
    let f = host_setup();
    f.store_snapshot(&snapshot(at(0), "h", false, software(&[])), at(0));
    let before = f.state_dump();
    for taken_at in [at(0), at(1), at(0) + HOUR] {
        assert_eq!(f.confirm(&[(E1, Table::Software, taken_at, "h")]), []);
        assert_eq!(f.state_dump(), before);
    }
    let moved = at(0) + HOUR + 1;
    f.confirm(&[(E1, Table::Software, moved, "h")]);
    assert_eq!(f.installed().confirmed_at, moved);
    // It is never moved back, and the next hour counts from it.
    for taken_at in [at(0), at(30), moved + HOUR] {
        f.confirm(&[(E1, Table::Software, taken_at, "h")]);
        assert_eq!(f.installed().confirmed_at, moved);
    }
    // The second entry of one call sees what the first one did.
    let twice = moved + 2 * HOUR;
    f.confirm(&[
        (E1, Table::Software, twice, "h"),
        (E1, Table::Software, twice - MINUTE, "h"),
    ]);
    assert_eq!(f.installed().confirmed_at, twice);
}

#[test]
fn a_confirmation_racing_a_snapshot_is_compared_again() {
    let f = host_setup();
    f.store_snapshot(&snapshot(at(0), "h", false, software(&[])), at(0));
    set_before_commit_hook(Box::new(|db| {
        let dai = Dai::open(db).unwrap();
        dai.store_host_snapshot(&snapshot(at(1), "h2", false, software(&[])), at(1))
            .unwrap();
    }));
    assert_eq!(
        f.confirm(&[(E1, Table::Software, at(90), "h")]),
        [(E1, Table::Software)]
    );
    let state = f.installed();
    assert_eq!(
        (state.confirmed_at, state.content_hash.as_str()),
        (at(1), "h2")
    );
}

// ---- Refusals ----

#[test]
fn a_snapshot_of_an_endpoint_that_is_not_the_customers_is_refused() {
    let f = host_setup();
    let sent = snapshot(at(0), "h", false, software(&[]));
    for (customer_id, endpoint) in [
        (CUSTOMER, UNKNOWN),
        (CUSTOMER, E3),
        (OTHER, E1),
        // A customer without settings.
        (77, E1),
    ] {
        let sent = DaiHostSnapshot {
            customer_id,
            endpoint,
            ..sent.clone()
        };
        assert_eq!(f.store_snapshot(&sent, at(0)), Outcome::Refused);
        assert_eq!(
            f.store_snapshot(&split(&sent, 2)[0], at(0)),
            Outcome::Refused
        );
    }
    assert!(f.state_dump().iter().all(Vec::is_empty));
}

#[test]
fn nothing_is_written_while_identification_or_the_kind_is_off() {
    let f = host_setup();
    let stored = snapshot(at(0), "h", false, software(&[("a", "1")]));
    f.store_snapshot(&stored, at(0));
    let parts = split(&snapshot(at(1), "h1", false, software(&[])), 2);
    f.store_snapshot(&parts[0], at(1));
    let before = f.state_dump();
    let state = f.installed();
    for (enabled, kinds) in [(true, &BATCH_KINDS[..]), (false, &HOST_KINDS[..])] {
        save_host(&f.dai(), CUSTOMER, enabled, Some(kinds), at(1));
        // The stored one again is refused, too.
        for sent in [
            &stored,
            &parts[1],
            &snapshot(at(2), "h2", false, software(&[])),
        ] {
            assert_eq!(f.store_snapshot(sent, at(2)), Outcome::Refused);
        }
        let entries = [
            (E1, Table::Software, at(200), "h"),
            (E1, Table::Software, at(200), "other"),
            (E1, Table::User, at(200), "h"),
        ];
        assert_eq!(f.confirm(&entries), []);
        assert_eq!(f.state_dump(), before);
        assert_eq!(f.installed(), state);
        // Neither has the table an age limit.
        f.store.dai().apply_whole_retention(at(1)).unwrap();
        assert_eq!(f.state_dump(), before);
    }
    save_host(&f.dai(), CUSTOMER, true, Some(&[Kind::HostState]), at(2));
    assert_eq!(f.store_snapshot(&parts[1], at(2)), Outcome::Stored);
}

#[test]
fn a_snapshot_or_a_confirmation_racing_a_settings_save_is_decided_again() {
    let turn_off = || {
        set_before_commit_hook(Box::new(|db| {
            let dai = Dai::open(db).unwrap();
            save_host(&dai, CUSTOMER, true, Some(&BATCH_KINDS), at(0));
        }));
    };
    let turn_on = |f: &Fixture| save_host(&f.dai(), CUSTOMER, true, Some(&HOST_KINDS), at(0));
    let f = host_setup();
    let whole = snapshot(at(0), "h", false, software(&[]));
    for sent in [&whole, &split(&whole, 2)[0]] {
        turn_off();
        assert_eq!(f.store_snapshot(sent, at(0)), Outcome::Refused);
        assert!(f.state_dump().iter().all(Vec::is_empty));
        turn_on(&f);
    }
    f.store_snapshot(&whole, at(0));
    let before = f.state_dump();
    turn_off();
    let entries = [
        (E1, Table::Software, at(200), "h"),
        (E1, Table::User, at(200), "h"),
    ];
    assert_eq!(f.confirm(&entries), []);
    assert_eq!(f.state_dump(), before);
}

#[test]
fn a_log_line_names_the_table_and_no_value() {
    let f = host_setup();
    let secret = "secret".repeat(100);
    let sent = |endpoint, taken_at| DaiHostSnapshot {
        endpoint,
        host_name: "secret-host".to_string(),
        ..snapshot(
            taken_at,
            "secret-hash",
            false,
            software(&[(&secret, "secret")]),
        )
    };
    for (snapshot, outcome) in [
        (sent(E1, at(1)), Outcome::Stored),
        (sent(E1, at(0)), Outcome::Refused),
        (sent(UNKNOWN, at(1)), Outcome::Refused),
    ] {
        let (answer, warnings) =
            crate::test::capture_warnings(|| f.store_snapshot(&snapshot, at(1)));
        assert_eq!(answer, outcome);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let named = format!(
            "customer {CUSTOMER}, endpoint {}, table Software",
            snapshot.endpoint
        );
        assert!(warnings[0].contains(&named), "{warnings:?}");
        assert!(!warnings[0].contains("secret"), "{warnings:?}");
    }
}

// ---- Counting, retention ----

#[test]
fn the_collection_status_counts_an_endpoint_with_recent_tables_once() {
    let f = host_setup();
    let now = NOON + 10 * DAY;
    let edge = now - DAY;
    let sent = |customer_id, endpoint, taken_at, rows| {
        let sent = DaiHostSnapshot {
            customer_id,
            endpoint,
            ..snapshot(taken_at, "h", false, rows)
        };
        assert_eq!(f.store_snapshot(&sent, now), Outcome::Stored);
    };
    assert_eq!(f.endpoint_counts(now), [0, 0, 0, 0]);
    sent(CUSTOMER, E1, edge - 1, Rows::Os(Vec::new()));
    sent(OTHER, E3, now, Rows::Os(Vec::new()));
    assert_eq!(f.endpoint_counts(now), [0, 0, 0, 0]);
    sent(CUSTOMER, E1, edge, software(&[]));
    assert_eq!(f.endpoint_counts(now), [0, 0, 0, 1]);
    assert_eq!(f.endpoint_counts(now + 1), [0, 0, 0, 0]);
    sent(CUSTOMER, E1, now, Rows::User(Vec::new()));
    sent(CUSTOMER, E1, now, Rows::Group(Vec::new()));
    assert_eq!(f.endpoint_counts(now), [0, 0, 0, 1]);
    // A time after `now` counts, and a confirmation does.
    sent(CUSTOMER, E2, now + HOUR, software(&[]));
    assert_eq!(f.endpoint_counts(now), [0, 0, 0, 2]);
    let later = now + 2 * DAY;
    assert_eq!(f.endpoint_counts(later), [0, 0, 0, 0]);
    f.confirm(&[(E1, Table::Os, later, "h")]);
    assert_eq!(f.endpoint_counts(later), [0, 0, 0, 1]);
    let other = f.store.dai_host_collection_status(OTHER, now).unwrap();
    assert_eq!(other.endpoints.last().unwrap().endpoints, 1);
}

/// Counting and confirming read no rows of a table: they succeed with rows
/// that cannot be read.
#[test]
fn the_count_and_a_confirmation_read_no_rows() {
    let f = host_setup();
    f.store_snapshot(&snapshot(at(0), "h", false, software(&[("a", "1")])), at(0));
    let map = Map::open(f.store.states.db(), STATE_FAMILIES[0]).unwrap();
    let rows = f.rows(STATE_FAMILIES[0]);
    assert_eq!(rows.len(), 2);
    let txn = f.store.states.db().transaction();
    // The heads of a customer come before its rows.
    txn.put_cf(map.cf, &rows[1].0, [0xff]).unwrap();
    txn.commit().unwrap();
    assert!(
        f.store
            .dai_host_state(CUSTOMER, E1, Table::Software)
            .is_err()
    );
    assert_eq!(f.endpoint_counts(at(1)), [0, 0, 0, 1]);
    assert_eq!(f.confirm(&[(E1, Table::Software, at(90), "h")]), []);
    assert_eq!(f.endpoint_counts(at(90) + DAY), [0, 0, 0, 1]);
}

#[test]
fn retention_deletes_discarded_parts_and_no_table() {
    let f = host_setup();
    f.store_snapshot(&snapshot(at(0), "h", false, software(&[("a", "1")])), at(0));
    let parts = |minute| split(&snapshot(at(minute), "h", false, software(&[])), 3);
    for part in &parts(1)[..2] {
        f.store_snapshot(part, at(1));
    }
    f.store_snapshot(&parts(2)[0], at(2));
    let state = f.installed();
    f.store
        .dai()
        .apply_whole_retention(at(1) + HOLD_TIME)
        .unwrap();
    assert_eq!(f.held(), (2, 3));
    f.store
        .dai()
        .apply_whole_retention(at(1) + HOLD_TIME + 1)
        .unwrap();
    assert_eq!(f.held(), (1, 1));
    assert_eq!(f.store_snapshot(&parts(2)[1], at(12)), Outcome::Staged);
    f.store
        .dai()
        .apply_whole_retention(at(0) + 1000 * DAY)
        .unwrap();
    assert_eq!(f.held(), (0, 0));
    assert_eq!(f.installed(), state);
}
