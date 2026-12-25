//! Tests of the identifier conflicts: how observations record them, what
//! merges and operator decisions make of them, their list and state, their
//! part in certainty and in the device list, and of the change history of a
//! device across merges.

use std::collections::BTreeSet;

use DaiConflictState::{Acknowledged, Dismissed, Open};

use super::super::super::{
    change_feed::FeedRow, device::decode_identifier_key,
    operator::set_before_operation_commit_hook, unknown_fingerprints::set_after_read_snapshot_hook,
};
use super::*;
use crate::{
    DaiCertainty, DaiConflict, DaiConflictKey, DaiConflictState, DaiDeviceChange,
    DaiDeviceChangeKey, DaiDeviceContextEdit, DaiDeviceError, DaiFeedChange, DaiFeedOrder,
    DaiFeedRequest,
    tables::{
        DAI_CHANGE_FEED, DAI_CONFLICTS, DAI_DEVICE_CHANGES, DAI_DEVICES, deserialize, serialize,
    },
};

const STATES: [DaiConflictState; 3] = [Open, Acknowledged, Dismissed];
const ADDRS: [&str; 4] = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
/// The account every test disputes, held by the first device.
const HOST: &str = "HOST$";
/// Another account.
const ALT: &str = "ALT$";
const NO_CHANGE: [(i64, FeedChange); 0] = [];

fn account(name: &str) -> Identifier {
    Identifier {
        kind: IdentifierKind::MachineAccount,
        value: format!("{name}@{REALM}"),
    }
}

/// Returns a fixture with four devices, holding the MACs 1 to 4 at
/// [`ADDRS`], of which the first holds the account [`HOST`], and their ids.
fn crowd() -> (Fixture, [Uuid; 4]) {
    let f = setup();
    for (n, addr) in (1..).zip(ADDRS) {
        f.applied(A, &long_ack(m(0), addr, n));
    }
    f.claim(1, HOST, m(1));
    collecting(&f, A, NOW);
    let devices = [1, 2, 3, 4].map(|n| f.owner(n));
    assert_eq!(
        f.identifier(&account(HOST)).unwrap().device,
        Some(devices[0])
    );
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    (f, devices)
}

/// Returns a fixture as [`crowd`] with a conflict of the first two devices,
/// recorded at `m(2)`, in `state`, and an empty feed.
fn disputed(state: DaiConflictState) -> (Fixture, [Uuid; 4]) {
    let (f, devices) = crowd();
    f.claim(2, HOST, m(2));
    if state != Open {
        f.set_state(f.conflict().id, 1, state).unwrap();
    }
    f.clear_feed();
    (f, devices)
}

fn opened(row: &ConflictRow, devices: &[Uuid]) -> FeedChange {
    FeedChange::ConflictOpened {
        conflict: row.id,
        identifier_kind: IdentifierKind::MachineAccount,
        devices: devices.iter().copied().collect(),
    }
}

fn set(devices: &[Uuid]) -> BTreeSet<Uuid> {
    devices.iter().copied().collect()
}

fn refusal<T: std::fmt::Debug>(result: anyhow::Result<T>) -> DaiDeviceError {
    result.unwrap_err().downcast().expect("a refusal")
}

/// Applies, in transactions of its own on `db`, a claim of `name` by the
/// device `n`, as [`Fixture::claim`] does.
fn claim_in(db: &rocksdb::OptimisticTransactionDB, n: usize, name: &str, time: i64) {
    let dai = open_dai(db);
    let slot = slot_floor(time).unwrap();
    enqueue_in(&dai, A, slot, &verified(ADDRS[n - 1], name), time, time);
    dai.apply_slot(A, slot, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
        .unwrap();
}

fn forward<K>(limit: usize) -> DaiPageRequest<K> {
    DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit,
    }
}

/// Reads every page of `read` in `direction`, checking each page's total and
/// whether it has more, and returns the rows in order.
fn read_pages<K, T>(
    direction: DaiPageDirection,
    limit: usize,
    total: usize,
    key: impl Fn(&T) -> K,
    read: impl Fn(&DaiPageRequest<K>) -> DaiPage<T>,
) -> Vec<T> {
    let mut request = DaiPageRequest {
        from: None,
        direction,
        limit,
    };
    let mut found: Vec<T> = Vec::new();
    loop {
        let page = read(&request);
        assert_eq!(page.total, total);
        let forward = direction == DaiPageDirection::Forward;
        let next = if forward {
            page.rows.last()
        } else {
            page.rows.first()
        };
        request.from = next.map(&key);
        let has_more = page.has_more;
        assert_eq!(has_more, found.len() + page.rows.len() < total);
        if forward {
            found.extend(page.rows);
        } else {
            found.splice(0..0, page.rows);
        }
        if !has_more {
            return found;
        }
    }
}

impl Fixture {
    /// Applies a verified O4 of the account `name` at the address of the
    /// device `n`, which holds the account from then on if none does.
    fn claim(&self, n: usize, name: &str, time: i64) {
        self.observed(A, &verified(ADDRS[n - 1], name), time, time);
    }

    fn conflicts(&self) -> BTreeMap<String, ConflictRow> {
        self.rows_of(DAI_CONFLICTS, CUSTOMER)
            .into_iter()
            .map(|(key, value)| {
                let (_, id) = decode_identifier_key(&key).unwrap();
                (id.value, deserialize(&value).unwrap())
            })
            .collect()
    }

    /// Returns the one conflict of [`CUSTOMER`], over [`HOST`].
    fn conflict(&self) -> ConflictRow {
        let mut conflicts = self.conflicts();
        let row = conflicts.remove(&account(HOST).value).unwrap();
        assert_eq!(conflicts, BTreeMap::new());
        row
    }

    fn set_state(&self, id: Uuid, version: u64, state: DaiConflictState) -> anyhow::Result<u64> {
        self.dai()
            .set_conflict_state(CUSTOMER, id, version, state, &NOW)
    }

    /// Returns the observed time and the change of each row of the feed of
    /// [`CUSTOMER`].
    fn stored_feed(&self) -> Vec<(i64, FeedChange)> {
        self.rows_of(DAI_CHANGE_FEED, CUSTOMER)
            .into_iter()
            .map(|(_, value)| deserialize::<FeedRow>(&value).unwrap())
            .map(|row| (row.observed_at, row.change))
            .collect()
    }

    fn merged(&self, survivor: Uuid, others: &[Uuid]) {
        self.dai()
            .merge_devices(
                CUSTOMER,
                survivor,
                others,
                &DaiDeviceContextEdit::default(),
                &NOW,
            )
            .unwrap();
    }

    fn set_account(&self, device: Uuid, name: Option<&str>) -> anyhow::Result<()> {
        let version = self.device(device).version;
        let value = name.map(|name| account(name).value);
        self.dai()
            .change_machine_account(CUSTOMER, device, version, value.as_deref(), &NOW)
    }

    /// Imports `asset` with the account `name` for the device of the MAC
    /// `n`.
    fn import_account(&self, asset: &str, n: u8, name: &str) -> DaiImportOutcome {
        let row = DaiImportRow {
            machine_account: Some(account(name).value),
            ..import_row(asset, &[n], &[])
        };
        self.dai()
            .import_devices(CUSTOMER, &[row], &NOW)
            .unwrap()
            .remove(0)
    }

    /// Returns the certainty of the answer at the address of the device `n`.
    fn certainty(&self, n: usize) -> DaiCertainty {
        let found = answer(self, at(None, ADDRS[n - 1], m(5)));
        assert_eq!(found.kind, DaiSubjectKind::Device);
        found.certainty.unwrap()
    }

    fn list(
        &self,
        states: Option<&[DaiConflictState]>,
        request: &DaiPageRequest<DaiConflictKey>,
    ) -> DaiPage<DaiConflict> {
        self.store
            .dai_conflicts(CUSTOMER, states, request, NOW)
            .unwrap()
    }

    /// Returns the devices the open conflict filter `value` matches, reading
    /// them page by page with the filter `also` too.
    fn filtered(&self, value: bool, also: impl Fn(&mut DaiDeviceFilter)) -> BTreeSet<Uuid> {
        let mut filter = DaiDeviceFilter {
            open_conflict: Some(value),
            ..DaiDeviceFilter::default()
        };
        also(&mut filter);
        let read = |request: &DaiPageRequest<Uuid>| {
            self.store
                .dai_devices(CUSTOMER, &filter, request, NOW)
                .unwrap()
        };
        let total = read(&forward(0)).total;
        let rows = read_pages(DaiPageDirection::Forward, 1, total, |row| row.device, read);
        assert_eq!(rows.len(), total);
        rows.into_iter().map(|row| row.device).collect()
    }
}

// ---- Observations ----

#[test]
fn a_first_clash_opens_a_conflict_also_during_the_learning_period_and_when_retried() {
    for learning in [true, false] {
        let (f, [one, two, ..]) = crowd();
        if !learning {
            enable_at(&f, NOON - 30 * DAY);
        }
        f.clear_feed();
        // The first attempt conflicts at its commit.
        set_before_apply_commit_hook(Box::new(|db| {
            let dai = open_dai(db);
            dai.write(|txn| dai.lock_customer(txn, CUSTOMER)).unwrap();
        }));
        let body = verified(ADDRS[1], HOST);
        f.observed(A, &body, m(2), m(3));
        let row = f.conflict();
        assert_eq!(row.id.get_version_num(), 4);
        assert_eq!(
            row,
            ConflictRow {
                devices: set(&[one, two]),
                first: m(2),
                last: m(3),
                id: row.id,
                version: 1,
                state: Open,
                state_time: NOON,
            }
        );
        assert_eq!(f.stored_feed(), [(m(2), opened(&row, &[one, two]))]);
        assert_eq!(f.identifier(&account(HOST)).unwrap().device, Some(one));

        // The feed names it with its devices as they are.
        let request = DaiFeedRequest {
            order: DaiFeedOrder::OldestFirst,
            from: None,
            limit: 10,
            kinds: None,
            recorded: None,
        };
        let page = f.store.dai_change_feed(CUSTOMER, &request, NOW).unwrap();
        let listed = f.list(None, &forward(10)).rows.remove(0);
        assert_eq!(page.changes.len(), 1);
        assert_eq!(
            page.changes[0].change,
            DaiFeedChange::ConflictOpened {
                conflict: listed.id,
                identifier_kind: DaiIdentifierKind::MachineAccount,
                devices: listed.devices,
            }
        );
    }
}

#[test]
fn a_customer_never_enabled_gets_conflicts_too() {
    let f = setup();
    let update = DaiSettingsUpdate {
        device_account_identification: false,
        observation_kinds: DaiSettings::default().enabled_observation_kinds(),
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 180 * 86_400,
        kerberos_preauth_realms: vec![REALM.to_string()],
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    f.dai().set_settings(OTHER, 0, &update, &NOON).unwrap();
    f.store.ensure_default_site(OTHER).unwrap();
    for (n, addr) in (1..=2).zip(ADDRS) {
        f.applied(D, &long_ack(m(0), addr, n));
        f.observed(D, &verified(addr, HOST), m(1), m(1));
    }
    assert_eq!(f.rows_of(DAI_CONFLICTS, OTHER).len(), 1);
    assert_eq!(f.rows_of(DAI_CHANGE_FEED, OTHER).len(), 1);
}

#[test]
fn the_same_devices_clashing_again_only_widen_the_times() {
    for state in STATES {
        let (f, _) = disputed(state);
        let before = f.conflict();
        assert_eq!(before.state, state);
        f.claim(2, HOST, m(6));
        // A late one, applied after a later one of its address.
        f.claim(2, HOST, t(90));
        // The holder's own logon is no clash.
        f.claim(1, HOST, m(9));
        assert_eq!(
            f.conflict(),
            ConflictRow {
                first: t(90),
                last: m(6),
                ..before
            }
        );
        assert_eq!(f.stored_feed(), NO_CHANGE);
    }
}

#[test]
fn a_third_device_opens_the_conflict_again_from_each_state() {
    for state in STATES {
        let (f, [one, two, three, _]) = disputed(state);
        let before = f.conflict();
        f.claim(3, HOST, m(4));
        let row = f.conflict();
        assert_eq!(
            row,
            ConflictRow {
                devices: set(&[one, two, three]),
                last: m(4),
                version: before.version + 1,
                state: Open,
                state_time: NOON,
                ..before
            }
        );
        assert_eq!(f.stored_feed(), [(m(4), opened(&row, &[one, two, three]))]);
    }
}

#[test]
fn a_late_clash_is_observed_at_its_own_time_and_a_replay_records_none() {
    let (f, [one, two, ..]) = crowd();
    f.applied(A, &long_ack(m(20), ADDRS[1], 2));
    f.clear_feed();
    f.claim(2, HOST, m(3));
    let row = f.conflict();
    assert_eq!((row.first, row.last), (m(3), m(3)));
    assert_eq!(f.stored_feed(), [(m(3), opened(&row, &[one, two]))]);

    // A late ACK has the address's evidence replayed, the O4 included.
    f.clear_feed();
    f.applied(A, &long_ack(m(2), ADDRS[1], 2));
    assert_eq!(f.conflict(), row);
    let dai = f.dai();
    dai.write(|txn| dai.delete_conflict(txn, CUSTOMER, &account(HOST)))
        .unwrap();
    f.applied(A, &long_ack(t(150), ADDRS[1], 2));
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    assert_eq!(f.stored_feed(), NO_CHANGE);
}

// ---- Certainty ----

#[test]
fn open_and_acknowledged_conflicts_lower_certainty_and_dismissed_ones_do_not() {
    let (f, [one, ..]) = crowd();
    let (high, low) = (DaiCertainty::High, DaiCertainty::Low);
    assert_eq!(f.certainty(1), high);
    f.claim(2, HOST, m(2));
    let id = f.conflict().id;
    assert_eq!((f.certainty(1), f.certainty(2)), (low, high));
    for (version, state, expected) in [
        (1, Acknowledged, low),
        (2, Dismissed, high),
        (3, Open, low),
        (4, Dismissed, high),
    ] {
        f.set_state(id, version, state).unwrap();
        assert_eq!(f.certainty(1), expected, "{state:?}");
    }

    // Of two conflicts, the one not dismissed counts.
    f.claim(1, ALT, m(3));
    f.claim(2, ALT, m(4));
    let alt = f.conflicts()[&account(ALT).value].id;
    assert_eq!(f.certainty(1), low);
    f.set_state(alt, 1, Dismissed).unwrap();
    assert_eq!(f.certainty(1), high);

    // An answer that is low by its binding stays low: past the lease, with
    // the binding still in effect.
    f.applied(A, &Lease::ack(m(10), ADDRS[0], 1));
    let expired = || answer(&f, at(None, ADDRS[0], m(16)));
    assert_eq!(expired().devices, [one]);
    assert_eq!(expired().certainty, Some(low));
    f.set_account(one, None).unwrap();
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    assert_eq!(expired().certainty, Some(low));
}

#[test]
fn certainty_is_high_again_after_each_kind_of_deletion() {
    type Deletion = fn(&Fixture, [Uuid; 4]);
    let deletions: [(&str, Deletion); 6] = [
        ("merge", |f, [one, two, ..]| f.merged(one, &[two])),
        ("split", |f, [one, ..]| {
            let id = DaiIdentifier::from(&account(HOST));
            f.dai().split_device(CUSTOMER, one, &[id], &NOW).unwrap();
        }),
        ("set", |f, [one, ..]| {
            f.set_account(one, Some(HOST)).unwrap();
        }),
        ("remove", |f, [one, ..]| f.set_account(one, None).unwrap()),
        ("import", |f, [one, ..]| {
            let outcome = f.import_account("asset", 1, ALT);
            assert_eq!(outcome, DaiImportOutcome::Attached { device: one });
        }),
        ("retention", |f, _| {
            let dai = f.dai();
            dai.delete_where(&dai.conflicts, |_, _| Ok(true)).unwrap();
        }),
    ];
    for (name, delete) in deletions {
        let (f, devices) = disputed(Open);
        assert_eq!(f.certainty(1), DaiCertainty::Low, "{name}");
        delete(&f, devices);
        assert_eq!(f.count(DAI_CONFLICTS), 0, "{name}");
        assert_eq!(f.certainty(1), DaiCertainty::High, "{name}");
        assert_eq!(f.stored_feed(), NO_CHANGE, "{name}");
    }
}

// ---- Merges ----

#[test]
fn a_merge_keeps_a_conflict_of_two_or_more_and_deletes_one_of_a_single_device() {
    for state in STATES {
        let (f, [one, two, three, four]) = disputed(state);
        let before = f.conflict();
        // The survivor was not in it.
        f.merged(three, &[two]);
        let row = f.conflict();
        assert_eq!(
            row,
            ConflictRow {
                devices: set(&[one, three]),
                version: before.version + 1,
                ..before
            }
        );
        // A merge of none of its devices leaves it.
        f.applied(A, &long_ack(m(3), "10.0.0.5", 5));
        f.merged(four, &[f.owner(5)]);
        assert_eq!(f.conflict(), row);
        // The holder merged into a stranger.
        f.merged(four, &[one]);
        assert_eq!(
            f.conflict(),
            ConflictRow {
                devices: set(&[three, four]),
                version: row.version + 1,
                ..row
            }
        );
        f.merged(three, &[four]);
        assert_eq!(f.count(DAI_CONFLICTS), 0);
        assert_eq!(f.stored_feed(), NO_CHANGE);

        // Another device clashes later: a new conflict.
        f.applied(A, &long_ack(m(4), "10.0.0.6", 6));
        f.observed(A, &verified("10.0.0.6", HOST), m(6), m(6));
        let new = f.conflict();
        assert_ne!(new.id, before.id);
        assert_eq!((new.version, new.state), (1, Open));
        assert_eq!(new.devices, set(&[three, f.owner(6)]));
    }
}

#[test]
fn an_observation_adding_a_device_within_its_merge_leaves_no_absorbed_device() {
    // The observation commits within the merge.
    let (f, [one, two, three, four]) = disputed(Dismissed);
    set_before_operation_commit_hook(Box::new(|db| claim_in(db, 3, HOST, m(4))));
    f.merged(four, &[three]);
    let row = f.conflict();
    assert_eq!(row.devices, set(&[one, two, four]));
    assert_eq!((row.state, row.version), (Open, 4));
    assert_eq!(f.stored_feed(), [(m(4), opened(&row, &[one, two, three]))]);
}

#[test]
fn a_merge_within_an_observation_adding_a_device_leaves_no_absorbed_device() {
    // The merge commits within the observation.
    let (f, [one, two, three, four]) = disputed(Dismissed);
    set_before_apply_commit_hook(Box::new(move |db| {
        open_dai(db)
            .merge_devices(
                CUSTOMER,
                four,
                &[three],
                &DaiDeviceContextEdit::default(),
                &NOW,
            )
            .unwrap();
    }));
    f.claim(3, HOST, m(4));
    let row = f.conflict();
    assert_eq!(row.devices, set(&[one, two, four]));
    assert_eq!((row.state, row.version), (Open, 3));
    assert_eq!(f.stored_feed(), [(m(4), opened(&row, &[one, two, four]))]);
}

#[test]
fn a_first_clash_within_the_merge_of_its_devices_leaves_no_conflict() {
    // A first clash within the merge of its two devices.
    let (f, [one, two, ..]) = crowd();
    set_before_operation_commit_hook(Box::new(|db| claim_in(db, 2, HOST, m(4))));
    f.merged(one, &[two]);
    assert_eq!(f.count(DAI_CONFLICTS), 0);
}

// ---- Operator decisions ----

/// Returns a fixture whose first device holds [`HOST`] and [`ALT`], both in
/// a dismissed conflict with the second one.
fn two_accounts() -> (Fixture, [Uuid; 4]) {
    let (f, devices) = crowd();
    f.claim(1, ALT, m(2));
    for name in [HOST, ALT] {
        f.claim(2, name, m(3));
    }
    for row in f.conflicts().into_values() {
        f.set_state(row.id, 1, Dismissed).unwrap();
    }
    f.clear_feed();
    assert_eq!(f.conflicts().len(), 2);
    (f, devices)
}

#[test]
fn setting_the_only_account_held_deletes_its_conflict_and_changes_nothing_else() {
    let (f, [one, two, ..]) = disputed(Acknowledged);
    let id = f.conflict().id;
    let families = [
        DAI_DEVICES,
        DAI_DEVICE_CHANGES,
        crate::tables::DAI_DEVICE_IDENTIFIERS,
        DAI_CHANGE_FEED,
    ];
    let before = families.map(|family| f.rows(family));
    f.set_account(one, Some(HOST)).unwrap();
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    assert_eq!(families.map(|family| f.rows(family)), before);
    f.claim(2, HOST, m(8));
    let new = f.conflict();
    assert_ne!(new.id, id);
    assert_eq!((new.version, new.state, new.first), (1, Open, m(8)));
    assert_eq!(f.stored_feed(), [(m(8), opened(&new, &[one, two]))]);
}

#[test]
fn setting_or_removing_an_account_deletes_the_conflicts_of_all_accounts_concerned() {
    // One of the accounts held, another one, and none, with the accounts
    // whose conflicts that deletes.
    let cases: [(Option<&str>, &[&str]); 3] = [
        (Some(HOST), &[HOST, ALT]),
        (Some("NEW$"), &[HOST, ALT, "NEW$"]),
        (None, &[HOST, ALT]),
    ];
    for (name, deleted) in cases {
        let (f, [one, two, three, _]) = two_accounts();
        // One over an account no device holds, and one of other devices.
        for (value, last) in [("NEW$", m(1)), ("STAYS$", m(1))] {
            f.put(
                DAI_CONFLICTS,
                &identifier_key(CUSTOMER, &account(value)),
                &conflict_row(&[two, three], m(0), last),
            );
        }
        let mut left = f.conflicts();
        assert_eq!(left.len(), 4);
        let deleted: Vec<_> = deleted
            .iter()
            .map(|value| (*value, left.remove(&account(value).value).unwrap()))
            .collect();
        f.set_account(one, name).unwrap();
        assert_eq!(f.conflicts(), left, "{name:?}");
        assert_eq!(f.stored_feed(), NO_CHANGE);

        // Each account clashes later: a new conflict.
        for ((value, old), time) in deleted.into_iter().zip((8..).step_by(2)) {
            let id = account(value);
            let holder = || f.identifier(&id).unwrap().device;
            if name != Some(value) {
                // The decision left it without a holder: the device uses it
                // again first.
                assert_eq!(holder(), None, "{name:?} {value}");
                f.claim(1, value, m(time));
            }
            assert_eq!(holder(), Some(one), "{name:?} {value}");
            assert_eq!(f.conflicts(), left, "{name:?} {value}");
            f.claim(2, value, m(time + 1));
            let new = f.conflicts().remove(&id.value).unwrap();
            assert_ne!(new.id, old.id, "{name:?} {value}");
            assert_eq!((new.version, new.state), (1, Open), "{name:?} {value}");
            assert_eq!(new.devices, set(&[one, two]), "{name:?} {value}");
            left.insert(id.value, new);
            assert_eq!(f.conflicts(), left, "{name:?} {value}");
        }
    }
}

#[test]
fn a_refused_operation_deletes_no_conflict() {
    let (f, [one, two, ..]) = two_accounts();
    f.claim(3, "THIRD$", m(4));
    let three = f.owner(3);
    let before = f.rows(DAI_CONFLICTS);
    let dai = f.dai();
    let version = f.device(one).version;
    let change = |version, value: Option<&str>| {
        refusal(dai.change_machine_account(CUSTOMER, one, version, value, &NOW))
    };
    let host = account(HOST).value;
    let stale = DaiDeviceError::StaleDeviceVersion { stored: version };
    assert_eq!(change(version - 1, Some(&host)), stale);
    assert_eq!(change(version - 1, None), stale);
    assert_eq!(
        change(version, Some(&account("THIRD$").value)),
        DaiDeviceError::MachineAccountHeld { device: three }
    );
    assert_eq!(
        change(version, Some("HOST$")),
        DaiDeviceError::InvalidMachineAccount
    );
    // The claimant cannot take it.
    assert_eq!(
        refusal(f.set_account(two, Some(HOST))),
        DaiDeviceError::MachineAccountHeld { device: one }
    );
    for outcome in [
        f.import_account("asset", 1, "THIRD$"),
        f.import_account("asset", 2, HOST),
    ] {
        assert!(
            matches!(
                outcome,
                DaiImportOutcome::Error(crate::DaiImportRowError::MachineAccountHeld { .. })
            ),
            "{outcome:?}"
        );
    }
    let all: Vec<DaiIdentifier> = f.device(one).identifiers.iter().map(Into::into).collect();
    assert_eq!(
        refusal(dai.split_device(CUSTOMER, one, &all, &NOW)),
        DaiDeviceError::SplitAllIdentifiers
    );
    // A merge that needs a choice between two owners.
    for (device, owner) in [(one, "Kim"), (two, "Lee")] {
        let edit = DaiDeviceContextEdit {
            owner: crate::DaiValueChange::Set(owner.to_string()),
            ..DaiDeviceContextEdit::default()
        };
        let version = f.device(device).version;
        f.store
            .set_dai_device_context(CUSTOMER, device, version, &edit)
            .unwrap();
    }
    assert_eq!(
        refusal(dai.merge_devices(
            CUSTOMER,
            one,
            &[two],
            &DaiDeviceContextEdit::default(),
            &NOW
        )),
        DaiDeviceError::MergeChoiceNeeded {
            values: vec![crate::DaiMergeValue::Owner]
        }
    );
    assert_eq!(f.rows(DAI_CONFLICTS), before);
}

#[test]
fn a_split_deletes_the_conflicts_of_the_accounts_it_moves_only() {
    let (f, [one, two, ..]) = two_accounts();
    let before = f.conflicts();
    let split = |id: &Identifier| {
        f.dai()
            .split_device(CUSTOMER, one, &[id.into()], &NOW)
            .unwrap()
    };
    let new = split(&account(ALT));
    let mut left = f.conflicts();
    assert_eq!(
        left.remove(&account(HOST).value).as_ref(),
        before.get(&account(HOST).value)
    );
    assert_eq!(left, BTreeMap::new());
    // Without an account: the MAC moves.
    split(&mac_id(1));
    assert_eq!(f.conflicts().len(), 1);
    assert_eq!(f.stored_feed(), NO_CHANGE);

    f.claim(2, ALT, m(8));
    let again = &f.conflicts()[&account(ALT).value];
    assert_ne!(again.id, before[&account(ALT).value].id);
    assert_eq!(again.devices, set(&[new, two]));
}

#[test]
fn an_import_deletes_the_conflict_of_an_account_only_if_its_holder_changes() {
    // The sole account, kept.
    let (f, [one, ..]) = disputed(Dismissed);
    let attached = DaiImportOutcome::Attached { device: one };
    let updated = DaiImportOutcome::Updated { device: one };
    let before = f.rows(DAI_CONFLICTS);
    assert_eq!(f.import_account("asset", 1, HOST), attached);
    assert_eq!(f.import_account("asset", 1, HOST), updated);
    assert_eq!(f.rows(DAI_CONFLICTS), before);
    // No account leaves it too.
    import(&f, CUSTOMER, import_row("asset", &[1], &[]));
    assert_eq!(f.rows(DAI_CONFLICTS), before);
    // Another account.
    assert_eq!(f.import_account("asset", 1, "NEW$"), updated);
    assert_eq!(f.count(DAI_CONFLICTS), 0);
}

#[test]
fn an_import_deletes_the_conflict_of_an_account_the_device_loses_only() {
    let (f, [one, two, ..]) = two_accounts();
    let host = f.conflicts().remove(&account(HOST).value).unwrap();
    let alt = f.conflicts().remove(&account(ALT).value).unwrap();
    for _ in 0..2 {
        let outcome = f.import_account("asset", 1, HOST);
        assert!(!matches!(outcome, DaiImportOutcome::Error(_)));
        assert_eq!(f.conflict(), host);
    }
    assert_eq!(f.identifier(&account(HOST)).unwrap().device, Some(one));
    assert_eq!(f.stored_feed(), NO_CHANGE);
    // The lost account attaches to whoever uses it next, and clashes anew.
    f.claim(2, ALT, m(8));
    assert_eq!(f.identifier(&account(ALT)).unwrap().device, Some(two));
    f.claim(1, ALT, m(9));
    assert_ne!(f.conflicts()[&account(ALT).value].id, alt.id);
}

#[test]
fn an_observation_adding_a_device_within_a_decision_leaves_no_conflict() {
    // The observation commits within the decision.
    let (f, [one, ..]) = disputed(Open);
    set_before_operation_commit_hook(Box::new(|db| claim_in(db, 3, HOST, m(4))));
    f.set_account(one, Some(HOST)).unwrap();
    assert_eq!(f.count(DAI_CONFLICTS), 0);
}

#[test]
fn a_decision_within_an_observation_adding_a_device_leaves_no_conflict() {
    // The decision commits within the observation: no device holds the
    // account any more.
    let (f, [one, _, three, _]) = disputed(Open);
    let version = f.device(one).version;
    set_before_apply_commit_hook(Box::new(move |db| {
        open_dai(db)
            .change_machine_account(CUSTOMER, one, version, None, &NOW)
            .unwrap();
    }));
    f.claim(3, HOST, m(4));
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    assert_eq!(f.identifier(&account(HOST)).unwrap().device, Some(three));
    assert_eq!(f.stored_feed(), NO_CHANGE);
}

// ---- The state ----

#[test]
fn each_state_can_be_set_from_each_other() {
    for from in STATES {
        for to in STATES {
            let (f, _) = disputed(from);
            let before = f.conflict();
            let later = NOW + MINUTE;
            let set = || {
                f.dai()
                    .set_conflict_state(CUSTOMER, before.id, before.version, to, &later)
            };
            if from == to {
                let rows = f.rows(DAI_CONFLICTS);
                assert_eq!(set().unwrap(), before.version);
                assert_eq!(f.rows(DAI_CONFLICTS), rows);
            } else {
                assert_eq!(set().unwrap(), before.version + 1);
                assert_eq!(
                    f.conflict(),
                    ConflictRow {
                        version: before.version + 1,
                        state: to,
                        state_time: later,
                        ..before.clone()
                    }
                );
                // The version just read is old now.
                assert_eq!(
                    refusal(set()),
                    DaiDeviceError::StaleConflictVersion {
                        stored: before.version + 1
                    }
                );
            }
            assert_eq!(f.stored_feed(), NO_CHANGE);
        }
    }
}

#[test]
fn an_old_version_and_an_unknown_id_are_refused_apart() {
    let (f, [one, two, ..]) = disputed(Acknowledged);
    let id = f.conflict().id;
    let other = conflict_row(&[one, two], m(0), m(0));
    f.put(
        DAI_CONFLICTS,
        &identifier_key(OTHER, &account(HOST)),
        &other,
    );
    let rows = f.rows(DAI_CONFLICTS);
    for version in [0, 1, 3] {
        // The version is checked also for the state the conflict has.
        for state in STATES {
            let refused = f
                .store
                .set_dai_conflict_state(CUSTOMER, id, version, state)
                .unwrap_err();
            assert!(!format!("{refused:?}").contains("HOST"));
            assert_eq!(
                refused.downcast_ref(),
                Some(&DaiDeviceError::StaleConflictVersion { stored: 2 })
            );
        }
    }
    for unknown in [Uuid::from_u128(1), other.id, one] {
        assert_eq!(
            refusal(f.set_state(unknown, 1, Dismissed)),
            DaiDeviceError::UnknownConflict { conflict: unknown }
        );
    }
    assert_eq!(f.rows(DAI_CONFLICTS), rows);

    // That of a deleted conflict, also when another took its place.
    f.set_account(one, Some(HOST)).unwrap();
    let gone = DaiDeviceError::UnknownConflict { conflict: id };
    assert_eq!(refusal(f.set_state(id, 2, Open)), gone);
    f.claim(2, HOST, m(8));
    assert_eq!(refusal(f.set_state(id, 1, Dismissed)), gone);
    assert_eq!(f.conflict().state, Open);
}

#[test]
fn a_device_joining_is_never_dismissed_unseen() {
    // Between the read and the change.
    let (f, _) = disputed(Open);
    let read = f.list(None, &forward(1)).rows.remove(0);
    f.claim(3, HOST, m(4));
    let stale = DaiDeviceError::StaleConflictVersion { stored: 2 };
    assert_eq!(
        refusal(f.set_state(read.id, read.version, Dismissed)),
        stale
    );
}

#[test]
fn a_device_joining_while_the_state_is_set_is_not_dismissed() {
    // While the change runs.
    let (f, _) = disputed(Open);
    set_before_operation_commit_hook(Box::new(|db| claim_in(db, 3, HOST, m(4))));
    assert_eq!(
        refusal(f.set_state(f.conflict().id, 1, Dismissed)),
        DaiDeviceError::StaleConflictVersion { stored: 2 }
    );
    assert_eq!(f.conflict().state, Open);
}

#[test]
fn a_state_set_while_a_device_joins_is_open_again() {
    // The change commits while the observation runs.
    for (n, version, state) in [(3, 3, Open), (2, 2, Dismissed)] {
        let (f, _) = disputed(Open);
        let id = f.conflict().id;
        set_before_apply_commit_hook(Box::new(move |db| {
            open_dai(db)
                .set_conflict_state(CUSTOMER, id, 1, Dismissed, &NOW)
                .unwrap();
        }));
        f.claim(n, HOST, m(4));
        let row = f.conflict();
        assert_eq!((row.id, row.version, row.state), (id, version, state));
        assert_eq!(row.last, m(4));
        assert_eq!(f.stored_feed().len(), usize::from(n == 3));
    }
}

// ---- The list and the device filter ----

#[test]
fn conflicts_are_listed_latest_first_and_page_by_page() {
    let (f, [one, two, three, _]) = crowd();
    assert_none(&f.list(None, &forward(10)).rows);
    let mut expected = Vec::new();
    // Equal last times, and each state several times.
    for (n, last) in (0_usize..).zip([3, 5, 3, 1, 5, 5, 2, 3]) {
        let row = ConflictRow {
            state: STATES[n % 3],
            version: n as u64,
            ..conflict_row(&[one, two, three], m(0), m(last))
        };
        let name = account(&format!("HOST{n}$"));
        f.put(DAI_CONFLICTS, &identifier_key(CUSTOMER, &name), &row);
        expected.push((name.value, row));
    }
    f.put(
        DAI_CONFLICTS,
        &identifier_key(OTHER, &account(HOST)),
        &conflict_row(&[one, two], m(0), m(9)),
    );
    expected.sort_by_key(|(_, row)| (-row.last, row.id));
    let filters: [Option<&[DaiConflictState]>; 6] = [
        None,
        Some(&[Open]),
        Some(&[Acknowledged]),
        Some(&[Dismissed]),
        Some(&[Dismissed, Open]),
        Some(&[]),
    ];
    for states in filters {
        let expected: Vec<Uuid> = expected
            .iter()
            .filter(|(_, row)| states.is_none_or(|states| states.contains(&row.state)))
            .map(|(_, row)| row.id)
            .collect();
        for direction in [DaiPageDirection::Forward, DaiPageDirection::Backward] {
            for limit in [1, 2, 3, 8, 100] {
                let read = |request: &_| f.list(states, request);
                let found = read_pages(direction, limit, expected.len(), DaiConflict::key, read);
                let found: Vec<Uuid> = found.iter().map(|row| row.id).collect();
                assert_eq!(found, expected, "{states:?} {direction:?} {limit}");
            }
        }
    }
    for (found, (value, row)) in f.list(None, &forward(100)).rows.iter().zip(&expected) {
        assert_eq!(&found.identifier.value, value);
        assert_eq!(found.identifier.kind, DaiIdentifierKind::MachineAccount);
        assert_eq!(
            (found.version, found.state, found.state_time),
            (row.version, row.state, row.state_time)
        );
        assert_eq!((found.first_seen, found.last_seen), (row.first, row.last));
        let devices: BTreeSet<Uuid> = found.devices.iter().map(|d| d.device).collect();
        assert_eq!(devices, row.devices);
    }
}

#[test]
fn the_devices_of_a_conflict_are_those_of_one_snapshot() {
    let (f, [one, two, three, _]) = disputed(Open);
    let named = Lease {
        hostname: Some("holder"),
        ..long_ack(m(3), ADDRS[0], 1)
    };
    f.applied(A, &named);
    let read = || f.list(None, &forward(10)).rows.remove(0);
    let before = read();
    let holder = before.devices.iter().find(|d| d.device == one).unwrap();
    assert_eq!(holder.representative_name.as_deref(), Some("holder"));
    let ips: Vec<IpAddr> = holder.current_ips.iter().map(|c| c.ip).collect();
    assert_eq!(ips, [ip(ADDRS[0])]);
    assert_eq!(before.devices.len(), 2);

    // A merge committing after the read started is not in it.
    set_after_read_snapshot_hook(Box::new(move |db| {
        open_dai(db)
            .merge_devices(
                CUSTOMER,
                three,
                &[two],
                &DaiDeviceContextEdit::default(),
                &NOW,
            )
            .unwrap();
    }));
    assert_eq!(read(), before);
    let after = read();
    assert_eq!((after.id, after.version), (before.id, 2));
    let devices: BTreeSet<Uuid> = after.devices.iter().map(|d| d.device).collect();
    assert_eq!(devices, set(&[one, three]));
}

#[test]
fn the_device_filter_follows_every_change_of_the_open_conflicts() {
    let (f, [one, two, three, four]) = crowd();
    let everyone = set(&[one, two, three, four]);
    let check = |expected: &[Uuid]| {
        let expected = set(expected);
        assert_eq!(f.filtered(true, |_| {}), expected);
        let all = f.devices().into_keys().collect::<BTreeSet<_>>();
        assert_eq!(f.filtered(false, |_| {}), &all - &expected);
    };
    assert_eq!(f.filtered(false, |_| {}), everyone);
    check(&[]);
    f.claim(2, HOST, m(2));
    check(&[one, two]);
    let id = f.conflict().id;
    f.set_state(id, 1, Acknowledged).unwrap();
    check(&[]);
    f.set_state(id, 2, Open).unwrap();
    check(&[one, two]);
    f.set_state(id, 3, Dismissed).unwrap();
    check(&[]);
    f.claim(3, HOST, m(3));
    check(&[one, two, three]);

    // With the other filters.
    f.store
        .set_dai_device_states(CUSTOMER, &[two, four], Some(DaiVerdict::Ignored), None)
        .unwrap();
    let ignored = |filter: &mut DaiDeviceFilter| filter.verdicts = Some(vec![DaiVerdict::Ignored]);
    assert_eq!(f.filtered(true, ignored), set(&[two]));
    assert_eq!(f.filtered(false, ignored), set(&[four]));
    let absent = DaiDeviceFilter::default();
    let all = f
        .store
        .dai_devices(CUSTOMER, &absent, &forward(10), NOW)
        .unwrap();
    assert_eq!(all.total, 4);

    // A device in an open and in a dismissed conflict.
    f.claim(1, ALT, m(4));
    f.claim(4, ALT, m(5));
    check(&[one, two, three, four]);
    let alt = f.conflicts()[&account(ALT).value].id;
    f.set_state(alt, 1, Dismissed).unwrap();
    check(&[one, two, three]);

    f.merged(four, &[two]);
    check(&[one, three, four]);
    f.set_account(one, None).unwrap();
    assert_eq!(f.count(DAI_CONFLICTS), 0);
    check(&[]);
}

// ---- Retention, deletion and the stored form ----

#[test]
fn conflicts_of_every_state_expire_and_go_with_their_customer() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let put = |customer, name: &str, state, last| {
        let row = ConflictRow {
            state,
            ..conflict_row(&[Uuid::from_u128(1), Uuid::from_u128(2)], NOON, last)
        };
        f.put(
            DAI_CONFLICTS,
            &identifier_key(customer, &account(name)),
            &row,
        );
    };
    for (n, state) in (0..).zip(STATES) {
        put(CUSTOMER, &format!("OLD{n}$"), state, NOON);
        put(CUSTOMER, &format!("NEW{n}$"), state, NOON + DAY);
        put(OTHER, &format!("OLD{n}$"), state, NOON + DAY);
    }
    f.retention(NOON + 180 * DAY);
    assert_eq!(f.count(DAI_CONFLICTS), 9);
    f.retention(NOON + 180 * DAY + 1);
    let left: Vec<String> = f.conflicts().into_keys().collect();
    assert_eq!(left, [0, 1, 2].map(|n| account(&format!("NEW{n}$")).value));
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_none(&f.rows_of(DAI_CONFLICTS, CUSTOMER));
    assert_eq!(f.rows_of(DAI_CONFLICTS, OTHER).len(), 3);
}

#[test]
fn the_stored_form_is_fixed_and_the_earlier_one_is_an_error() {
    for (index, state) in (0_u8..).zip(STATES) {
        assert_eq!(serialize(&state).unwrap(), [index]);
    }
    let devices = set(&[Uuid::from_u128(1), Uuid::from_u128(2)]);
    let earlier = serialize(&(devices, NOON, m(1))).unwrap();
    assert!(deserialize::<ConflictRow>(&earlier).is_err());
}

/// The operations the documentation names fail while a conflict is stored in
/// the earlier form, and succeed once its row is deleted.
#[test]
fn a_conflict_in_the_earlier_form_fails_what_reads_it_until_it_is_deleted() {
    let (f, [one, two, three, four]) = crowd();
    let claim = verified(ADDRS[1], HOST);
    let slot = slot_floor(m(2)).unwrap();
    f.enqueue(A, &claim, m(2), m(2));
    let key = identifier_key(CUSTOMER, &account(HOST));
    f.put(DAI_CONFLICTS, &key, &(set(&[one, two]), m(1), m(1)));

    let apply = || {
        f.dai()
            .apply_slot(A, slot, DAI_APPLY_DEFAULT_MAX_COUNT, NOON)
    };
    // The merged devices are not in the conflict.
    let merge = || {
        let keep = DaiDeviceContextEdit::default();
        f.dai().merge_devices(CUSTOMER, three, &[four], &keep, &NOW)
    };
    let list = |customer| f.store.dai_conflicts(customer, None, &forward(10), NOW);
    let filter = DaiDeviceFilter {
        open_conflict: Some(true),
        ..DaiDeviceFilter::default()
    };
    let filtered = || f.store.dai_devices(CUSTOMER, &filter, &forward(10), NOW);
    let resolve = || {
        let items = [at(None, ADDRS[0], m(5))];
        let options = crate::DaiResolveOptions::default();
        f.store.dai_resolve(CUSTOMER, &items, options, NOW)
    };
    // The conflict is far from expiring.
    let retain = || f.store.dai().apply_whole_retention(NOON);

    assert!(apply().is_err());
    assert!(merge().is_err());
    assert!(list(CUSTOMER).is_err());
    assert!(filtered().is_err());
    assert!(resolve().is_err());
    assert!(f.set_state(Uuid::from_u128(1), 1, Dismissed).is_err());
    assert!(retain().is_err());
    assert!(list(OTHER).is_ok());

    f.dai()
        .write(|txn| Dai::delete_row(txn, &f.dai().conflicts, &key))
        .unwrap();
    retain().unwrap();
    apply().unwrap();
    merge().unwrap();
    assert_eq!(list(CUSTOMER).unwrap().total, 1);
    assert_eq!(f.conflict().devices, set(&[one, two]));
    assert_eq!(filtered().unwrap().total, 2);
    resolve().unwrap();
}

// ---- The change history ----

/// Returns the position of each entry stored under one of `devices`, in the
/// order of the history.
fn stored_history(f: &Fixture, devices: &[Uuid]) -> Vec<DaiDeviceChangeKey> {
    let mut keys: Vec<DaiDeviceChangeKey> = devices
        .iter()
        .flat_map(|device| {
            f.changes(*device)
                .into_iter()
                .map(|(version, entry)| DaiDeviceChangeKey {
                    time: entry.time,
                    device: *device,
                    version,
                })
        })
        .collect();
    keys.sort_by(|a, b| (b.time, a.device, b.version).cmp(&(a.time, b.device, a.version)));
    keys
}

fn keys(history: &[DaiDeviceChange]) -> Vec<DaiDeviceChangeKey> {
    history.iter().map(DaiDeviceChange::key).collect()
}

#[test]
fn a_history_holds_the_entries_of_every_absorbed_device_once() {
    let (f, [one, two, three, four]) = crowd();
    // A late observation adds an entry older than its version suggests.
    f.applied(
        A,
        &Lease {
            hostname: Some("late"),
            ..long_ack(m(-10), "10.0.0.9", 1)
        },
    );
    let stored = stored_history(&f, &[one]);
    let versions: Vec<u64> = stored.iter().map(|key| key.version).collect();
    assert_eq!(versions, [2, 1, 3]);
    assert_eq!(keys(&f.history(one)), stored);

    f.merged(two, &[one]);
    assert_eq!(keys(&f.history(two)), stored_history(&f, &[one, two]));
    f.merged(three, &[two]);
    let history = f.history(three);
    let expected = stored_history(&f, &[one, two, three]);
    assert_eq!(keys(&history), expected);
    // The entries of both merges have one time.
    assert!(history.iter().filter(|c| c.time == NOW).count() >= 4);
    assert!(history.windows(2).all(|pair| pair[0].time >= pair[1].time));
    // Every old id gives the same; related devices are current ones.
    for old in [one, two] {
        assert_eq!(f.history(old), history);
    }
    for entry in &history {
        assert!(entry.related_device.is_none_or(|device| device == three));
        let (_, stored) = f
            .changes(entry.device)
            .into_iter()
            .find(|(version, _)| *version == entry.version)
            .unwrap();
        assert_eq!(entry.time, stored.time);
        assert_eq!(entry.fields.len(), stored.fields.len());
    }
    // Another device's entries, those of an unknown id and of another
    // customer's device are not in it.
    assert_eq!(keys(&f.history(four)), stored_history(&f, &[four]));
    assert_none(&f.history(Uuid::from_u128(1)));
    let others = import(&f, OTHER, import_row("other", &[9], &[]));
    assert_none(&f.history(others));

    // Page by page, both ways.
    let read = |request: &_| {
        f.store
            .dai_device_changes(CUSTOMER, three, request)
            .unwrap()
    };
    for direction in [DaiPageDirection::Forward, DaiPageDirection::Backward] {
        for limit in [1, 2, 3, 100] {
            let total = expected.len();
            let found = read_pages(direction, limit, total, DaiDeviceChange::key, read);
            assert_eq!(found, history, "{direction:?} {limit}");
        }
    }
}

#[test]
fn a_history_position_stays_valid_when_the_device_is_merged() {
    let (f, [one, two, ..]) = crowd();
    f.store
        .set_dai_device_states(CUSTOMER, &[one], Some(DaiVerdict::Confirmed), None)
        .unwrap();
    let before = f.history(one);
    assert!(before.len() >= 3);
    let read = |device, request: &_| {
        f.store
            .dai_device_changes(CUSTOMER, device, request)
            .unwrap()
    };
    let mut request = forward(2);
    let first = read(one, &request);
    assert_eq!(first.rows, before[..2]);
    f.merged(two, &[one]);
    request.from = first.rows.last().map(DaiDeviceChange::key);
    request.limit = 100;
    let position = request.from.unwrap();
    // The rest follows, with the other device's older entries, whichever id
    // is asked for.
    let expected: Vec<_> = stored_history(&f, &[one, two])
        .into_iter()
        .filter(|key| *key > position)
        .collect();
    for device in [one, two] {
        let rest = read(device, &request);
        assert!(!rest.has_more);
        assert_eq!(keys(&rest.rows), expected);
        let own: Vec<_> = rest.rows.into_iter().filter(|c| c.device == one).collect();
        assert_eq!(own, before[2..]);
    }
}
