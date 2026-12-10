use super::*;
use crate::tables::allocation_test::{TestDatabase, timestamp};

const HOST: &str = "host-a.example";
const TARGET: &str = "piglet";

/// A request key in the form the client-supplied one takes: a `UUIDv4`,
/// canonical and hyphenated, and so lowercase.
const REQUEST_KEY: &str = "9d5cb6e0-0a3f-41de-9f0a-6b0f4e5c1a27";
const OTHER_REQUEST_KEY: &str = "3f2c8b41-5e6d-4a7b-b8c9-0d1e2f3a4b5c";

/// The digest of [`golden_intent`], which pins the transcript.
const GOLDEN_DIGEST: &str = "f1fe59cef4eeb87894277683a26db53d8aabec6be67533df78c4cc64d805f654";
/// The digest of [`golden_intent`] asking to run as root, which pins the
/// byte that adds to the transcript.
const GOLDEN_RUN_AS_ROOT_DIGEST: &str =
    "ebccc4febcb188dd3dde6af87d29536a0f04ba978d3375d1beeaaa7e8a8c467b";

const ACTIONS: [Action; 5] = [
    Action::Install,
    Action::Update,
    Action::Remove,
    Action::Onboard,
    Action::ApplyConfig,
];
const PHASES: [Phase; 4] = [
    Phase::Pending,
    Phase::Dispatched,
    Phase::AwaitingReport,
    Phase::Completed,
];
const CLEANUP_STATES: [CleanupState; 2] = [
    CleanupState::PendingDeregister,
    CleanupState::PendingIdentityTeardown,
];
const OUTCOMES: [Outcome; 4] = [
    Outcome::Succeeded,
    Outcome::Failed,
    Outcome::RolledBack,
    Outcome::Cancelled,
];
const FAILURE_KINDS: [FailureKind; 14] = [
    FailureKind::HostDiskSpace,
    FailureKind::HostAgentUnsupported,
    FailureKind::HostNotPrepared,
    FailureKind::UnmanagedInstance,
    FailureKind::ServiceFailed,
    FailureKind::NotApplied,
    FailureKind::TrustAnchorRefused,
    FailureKind::BuildNotServable,
    FailureKind::NoConfirmation,
    FailureKind::Other,
    FailureKind::PortInUse,
    FailureKind::ServiceAccountConflict,
    FailureKind::NamespaceRootUnexpected,
    FailureKind::ManagedSecretsLost,
];

type TestDb = TestDatabase<OperationAttempt>;

impl TestDb {
    fn table(&self) -> Table<'_, OperationAttempt> {
        Table::<OperationAttempt>::open(&self.db).unwrap()
    }

    /// Every key in the column family, the index entries included.
    fn raw_keys(&self) -> Vec<Vec<u8>> {
        let cf = self.db.cf_handle(super::super::OPERATION_ATTEMPTS).unwrap();
        self.db
            .iterator_cf(cf, IteratorMode::Start)
            .map(|entry| entry.unwrap().0.to_vec())
            .collect()
    }

    /// Every idempotency key the latest pointers name.
    fn pointed_at_keys(&self) -> Vec<String> {
        let cf = self
            .db
            .cf_handle(super::super::OPERATION_ATTEMPT_LATEST)
            .unwrap();
        self.db
            .iterator_cf(cf, IteratorMode::Start)
            .map(|entry| String::from_utf8(entry.unwrap().1.to_vec()).unwrap())
            .collect()
    }
}

/// A module attempt: the instance dimension applies, so it is recorded.
///
/// It is an update rather than an install, because an update is keyed by
/// a `REview`-generated value and carries no request digest — which is
/// what lets the tests below key one by a readable name. An install is
/// built by [`install_attempt`].
fn module_attempt(idempotency_key: &str) -> OperationAttempt {
    OperationAttempt {
        idempotency_key: idempotency_key.to_string(),
        host: "host-a.example".to_string(),
        target: "sensor".to_string(),
        instance: Some(1),
        action: Action::Update,
        install_intent: None,
        config_template: None,
        package_digest: "sha256:aaa".to_string(),
        resolved_version: "1.2.3".to_string(),
        resolved_commit: "c0ffee".to_string(),
        phase: Phase::Pending,
        cleanup_state: None,
        started_at: timestamp(1_700_000_000),
        retry_policy: RetryPolicy {
            max_attempts: 5,
            attempts_made: 0,
            backoff_seconds: 30,
        },
        outcome: None,
        failure_kind: None,
        finalized_at: None,
        expires_at: timestamp(1_700_086_400),
        backup_id: None,
        pre_update_version: None,
        privilege_profile: None,
        managed_secrets: Vec::new(),
        managed_config_digest: None,
        apply_result: None,
    }
}

/// A core-component attempt: its class has no instance dimension.
fn core_attempt(idempotency_key: &str) -> OperationAttempt {
    OperationAttempt {
        idempotency_key: idempotency_key.to_string(),
        host: "host-b.example".to_string(),
        target: "review".to_string(),
        instance: None,
        action: Action::Update,
        install_intent: None,
        config_template: None,
        package_digest: "sha256:bbb".to_string(),
        resolved_version: "0.47.0".to_string(),
        resolved_commit: "deadbeef".to_string(),
        phase: Phase::Dispatched,
        cleanup_state: None,
        started_at: timestamp(1_700_000_100),
        retry_policy: RetryPolicy {
            max_attempts: 3,
            attempts_made: 1,
            backoff_seconds: 60,
        },
        outcome: None,
        failure_kind: None,
        finalized_at: None,
        expires_at: timestamp(1_700_100_000),
        backup_id: None,
        pre_update_version: None,
        privilege_profile: None,
        managed_secrets: Vec::new(),
        managed_config_digest: None,
        apply_result: None,
    }
}

/// An onboarding attempt: no package yet, so every package-scoped field is
/// the empty string.
fn onboard_attempt(idempotency_key: &str) -> OperationAttempt {
    OperationAttempt {
        idempotency_key: idempotency_key.to_string(),
        host: "pending.example".to_string(),
        target: String::new(),
        instance: None,
        action: Action::Onboard,
        install_intent: None,
        config_template: None,
        package_digest: String::new(),
        resolved_version: String::new(),
        resolved_commit: String::new(),
        phase: Phase::Pending,
        cleanup_state: Some(CleanupState::PendingIdentityTeardown),
        started_at: timestamp(1_700_000_200),
        retry_policy: RetryPolicy {
            max_attempts: 1,
            attempts_made: 0,
            backoff_seconds: 0,
        },
        outcome: None,
        failure_kind: None,
        finalized_at: None,
        expires_at: timestamp(1_700_003_800),
        backup_id: None,
        pre_update_version: None,
        privilege_profile: None,
        managed_secrets: Vec::new(),
        managed_config_digest: None,
        apply_result: None,
    }
}

/// A live attempt on the given triple.
fn live_attempt(
    idempotency_key: &str,
    host: &str,
    target: &str,
    instance: Option<u32>,
) -> OperationAttempt {
    let mut attempt = module_attempt(idempotency_key);
    attempt.host = host.to_string();
    attempt.target = target.to_string();
    attempt.instance = instance;
    attempt
}

/// An install on the given triple: keyed by the request key the client
/// supplied and carrying the digest of the request it was submitted with,
/// which is the only shape the store accepts an install in.
fn install_attempt(
    request_key: &str,
    host: &str,
    target: &str,
    instance: Option<u32>,
) -> OperationAttempt {
    let mut attempt = live_attempt(request_key, host, target, instance);
    attempt.action = Action::Install;
    attempt.install_intent = Some(golden_intent().digest().unwrap());
    attempt.config_template = golden_intent().config_template;
    attempt
}

/// A terminal attempt on the given triple, owing nothing, with
/// `started_at` and `expires_at` set apart so that a test can tell which
/// of the two an implementation ordered by.
///
/// It is finalized at its `started_at`, so a test that cares about the
/// two separately moves `finalized_at` itself.
fn terminal_attempt(
    idempotency_key: &str,
    host: &str,
    target: &str,
    instance: Option<u32>,
    started_at: i64,
    expires_at: i64,
) -> OperationAttempt {
    let mut attempt = live_attempt(idempotency_key, host, target, instance);
    attempt.phase = Phase::Completed;
    attempt.outcome = Some(Outcome::Succeeded);
    attempt.started_at = timestamp(started_at);
    attempt.finalized_at = Some(timestamp(started_at));
    attempt.expires_at = timestamp(expires_at);
    attempt
}

/// The same attempt, owing a cleanup: the obligation is what takes the
/// finalization instant back off it.
fn owing(mut attempt: OperationAttempt, cleanup_state: CleanupState) -> OperationAttempt {
    attempt.cleanup_state = Some(cleanup_state);
    attempt.finalized_at = None;
    attempt
}

fn bound(max_age_seconds: i64, max_terminal_per_triple: usize) -> RetentionBound {
    RetentionBound {
        max_age: jiff::SignedDuration::from_secs(max_age_seconds),
        max_terminal_per_triple,
    }
}

fn round_trip(attempt: &OperationAttempt) -> OperationAttempt {
    OperationAttempt::from_key_value(attempt.record_key(), &attempt.record_value()).unwrap()
}

/// How many entries the owed-cleanup key space holds.
fn owed_cleanup_entries(test_db: &TestDb) -> usize {
    test_db
        .raw_keys()
        .into_iter()
        .filter(|key| key.first() == Some(&OWED_CLEANUP))
        .count()
}

/// The request the golden vector is taken over.
///
/// The listener keys are deliberately out of order and the addresses of
/// both families, so the vector pins the sort and the rendering as well
/// as the field order.
fn golden_intent() -> InstallIntent {
    InstallIntent {
        host: "host-a.example".to_string(),
        target: "giganto".to_string(),
        run_as_root: false,
        selector: BuildSelector::Version("1.2.3".to_string()),
        on_failure: OnFailure::Rollback,
        config_template: Some("baseline".to_string()),
        bind_addrs: Some(vec![
            (
                "ingest".to_string(),
                "[2001:DB8:0:0:0:0:0:1]:38370".parse().unwrap(),
            ),
            ("graphql".to_string(), "192.168.0.1:8443".parse().unwrap()),
        ]),
    }
}

fn keys(
    table: &Table<'_, OperationAttempt>,
    direction: Direction,
    from: Option<&[u8]>,
) -> Vec<String> {
    table
        .iter(direction, from)
        .map(|attempt| attempt.map(|attempt| attempt.idempotency_key))
        .collect::<Result<Vec<_>>>()
        .unwrap()
}

#[test]
fn keys_by_idempotency_key_alone() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let first = module_attempt("op-1");
    table.upsert(&first).unwrap();

    // The same logical operation, re-driven with new field values.
    let mut second = first.clone();
    second.host = "host-z.example".to_string();
    second.phase = Phase::Completed;
    second.outcome = Some(Outcome::Succeeded);
    second.finalized_at = Some(timestamp(1_700_000_100));
    second.retry_policy.attempts_made = 2;
    table.upsert(&second).unwrap();

    let stored = table
        .iter(Direction::Forward, None)
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(stored, vec![second.clone()]);
    assert_eq!(table.get("op-1").unwrap(), Some(second));

    assert_eq!(table.get("op-missing").unwrap(), None);
    table.delete("op-1").unwrap();
    assert_eq!(table.get("op-1").unwrap(), None);
    // The row's index entries and the pointer that named it go with it,
    // leaving nothing behind.
    assert_eq!(test_db.raw_keys(), Vec::<Vec<u8>>::new());
    assert_eq!(test_db.pointed_at_keys(), Vec::<String>::new());
}

#[test]
fn records_the_instance_without_allocating_it() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let module = module_attempt("op-module");
    let core = core_attempt("op-core");
    table.upsert(&module).unwrap();
    table.upsert(&core).unwrap();

    assert_eq!(table.get("op-module").unwrap().unwrap().instance, Some(1));
    assert_eq!(table.get("op-core").unwrap().unwrap().instance, None);
    assert_eq!(round_trip(&module), module);
    assert_eq!(round_trip(&core), core);
}

#[test]
fn onboard_attempt_leaves_every_package_field_empty() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let onboard = onboard_attempt("op-onboard");
    table.upsert(&onboard).unwrap();

    let stored = table.get("op-onboard").unwrap().unwrap();
    assert_eq!(stored, onboard);
    assert_eq!(stored.action, Action::Onboard);
    assert_eq!(stored.target, "");
    assert_eq!(stored.package_digest, "");
    assert_eq!(stored.resolved_version, "");
    assert_eq!(stored.resolved_commit, "");
    assert_eq!(stored.instance, None);
    assert_eq!(stored.expires_at, timestamp(1_700_003_800));
}

#[test]
fn core_update_backup_fields_are_set_or_unset_together() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut with_backup = core_attempt("op-review-update");
    with_backup.backup_id = Some(7);
    with_backup.pre_update_version = Some("0.46.0".to_string());
    let without_backup = module_attempt("op-plain");

    for attempt in [&with_backup, &without_backup] {
        assert_eq!(
            attempt.backup_id.is_some(),
            attempt.pre_update_version.is_some()
        );
        table.upsert(attempt).unwrap();
        assert_eq!(
            table.get(&attempt.idempotency_key).unwrap().as_ref(),
            Some(attempt)
        );
        assert_eq!(round_trip(attempt), *attempt);
    }
}

#[test]
fn distinguishes_hosts_and_commits_of_the_same_target() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut on_host_a = module_attempt("op-host-a");
    on_host_a.host = "host-a.example".to_string();
    let mut on_host_b = module_attempt("op-host-b");
    on_host_b.host = "host-b.example".to_string();

    // Finished attempts: one triple holds at most one live attempt, and
    // `op-host-a` already holds this one.
    let mut first_commit = module_attempt("op-commit-1");
    first_commit.resolved_commit = "1111111".to_string();
    first_commit.outcome = Some(Outcome::Succeeded);
    first_commit.finalized_at = Some(timestamp(1_700_000_300));
    let mut second_commit = module_attempt("op-commit-2");
    second_commit.resolved_commit = "2222222".to_string();
    second_commit.outcome = Some(Outcome::Succeeded);
    second_commit.finalized_at = Some(timestamp(1_700_000_400));

    for attempt in [&on_host_a, &on_host_b, &first_commit, &second_commit] {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(on_host_a.target, on_host_b.target);
    assert_eq!(
        table.get("op-host-a").unwrap().unwrap().host,
        "host-a.example"
    );
    assert_eq!(
        table.get("op-host-b").unwrap().unwrap().host,
        "host-b.example"
    );

    assert_eq!(
        first_commit.resolved_version,
        second_commit.resolved_version
    );
    assert_eq!(
        table.get("op-commit-1").unwrap().unwrap().resolved_commit,
        "1111111"
    );
    assert_eq!(
        table.get("op-commit-2").unwrap().unwrap().resolved_commit,
        "2222222"
    );

    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-commit-1", "op-commit-2", "op-host-a", "op-host-b"],
        "four distinct idempotency keys must yield four rows, in key order"
    );
}

#[test]
fn iterates_in_key_order_from_either_end_and_from_a_seek_key() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // Each on its own instance, because one triple holds at most one live
    // attempt.
    for (instance, key) in ["op-1", "op-2", "op-3"].into_iter().enumerate() {
        let mut attempt = module_attempt(key);
        attempt.instance = u32::try_from(instance).ok();
        table.upsert(&attempt).unwrap();
    }

    assert_eq!(
        keys(&table, Direction::Reverse, None),
        ["op-3", "op-2", "op-1"]
    );
    // A resumed scan seeks to a key, and the key it seeks to is included.
    assert_eq!(
        keys(&table, Direction::Forward, Some(b"op-2")),
        ["op-2", "op-3"]
    );
    assert_eq!(
        keys(&table, Direction::Reverse, Some(b"op-2")),
        ["op-2", "op-1"]
    );
    // A key that was never written seeks to the next one in the direction
    // of travel, so a scan resuming past a deleted row does not stall.
    assert_eq!(keys(&table, Direction::Forward, Some(b"op-25")), ["op-3"]);

    // An attempt that is non-terminal and still owes a cleanup owns an
    // entry in all three indexes, so it is the case that puts the most of
    // the reserved space in the iterator's way.
    let mut owes_cleanup = module_attempt("op-4");
    owes_cleanup.instance = Some(3);
    owes_cleanup.cleanup_state = Some(CleanupState::PendingDeregister);
    table.upsert(&owes_cleanup).unwrap();
    let index_entries = test_db
        .raw_keys()
        .into_iter()
        .filter(|key| key.first().is_some_and(|first| *first >= RESERVED))
        .count();
    assert_eq!(
        index_entries, 9,
        "the three earlier attempts own two entries each, and this one owns three"
    );

    // `keys` unwraps the decode of every item, so this is also the
    // assertion that the bounded scan yields no index key.
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-1", "op-2", "op-3", "op-4"]
    );
}

#[test]
fn reports_an_undecodable_value_and_tolerates_a_missing_key() {
    let test_db = TestDb::new();
    let table = test_db.table();

    table.map.put(b"op-corrupt", b"not a stored value").unwrap();
    assert!(table.get("op-corrupt").is_err());

    // Deleting a key that was never written is not an error, so a re-driven
    // cleanup need not check first.
    table.delete("op-never-written").unwrap();
}

#[test]
fn deleting_an_undecodable_row_takes_its_index_entries_with_it() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut attempt = live_attempt("op-1", HOST, TARGET, Some(1));
    attempt.cleanup_state = Some(CleanupState::PendingDeregister);
    table.upsert(&attempt).unwrap();
    // Corrupt the row in place, leaving its three index entries behind.
    table.map.put(b"op-1", b"not a stored value").unwrap();

    table.delete("op-1").unwrap();
    assert_eq!(table.get("op-1").unwrap(), None);
    // Nothing of it is left, the single-flight entry included: an orphaned
    // one is checked as raw presence, so it would hold the triple's slot
    // against every later attempt while `live_attempt` reported it free.
    assert_eq!(test_db.raw_keys(), Vec::<Vec<u8>>::new());
    assert_eq!(table.live_attempt(HOST, TARGET, Some(1)).unwrap(), None);
    table
        .upsert(&live_attempt("op-2", HOST, TARGET, Some(1)))
        .unwrap();

    // The same holds for the pointer, which a corrupt row cannot name
    // either: it is found by scanning for the key it holds.
    let finalized = terminal_attempt("op-3", HOST, TARGET, Some(2), 1_000, 9_000);
    table.upsert(&finalized).unwrap();
    assert_eq!(test_db.pointed_at_keys(), ["op-3"]);
    table.map.put(b"op-3", b"not a stored value").unwrap();
    table.delete("op-3").unwrap();
    assert_eq!(test_db.pointed_at_keys(), Vec::<String>::new());
    assert_eq!(table.latest_attempt(HOST, TARGET, Some(2)).unwrap(), None);
}

#[test]
fn rejects_an_empty_idempotency_key() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let empty_key = module_attempt("");
    assert!(table.upsert(&empty_key).is_err());
    assert_eq!(table.iter(Direction::Forward, None).count(), 0);

    // Why the write path rejects it rather than storing an odd-looking row:
    // the shared iterator reads an empty key as indexed-table metadata and
    // skips it, so an attempt stored under one would be invisible to every
    // scan this ledger exists to support, including the owed-cleanup scan.
    table.map.put(b"", &empty_key.record_value()).unwrap();
    assert_eq!(table.iter(Direction::Forward, None).count(), 0);
    assert!(table.get("").is_err());

    // A real row alongside it still reads back, and the stray one stays
    // absent from the scan until `delete` clears it.
    table.upsert(&module_attempt("op-1")).unwrap();
    assert_eq!(keys(&table, Direction::Forward, None), ["op-1"]);
    table.delete("").unwrap();
    assert_eq!(table.get("").unwrap(), None);
}

#[test]
fn reports_a_key_that_is_not_an_idempotency_key() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // `get` cannot reach this, because its key comes from a `&str`;
    // iteration is the one path that hands `from_key_value` raw bytes.
    // Below the reserved space, so the scan still reaches it: a key from
    // `RESERVED` up belongs to an index and is not read as a record.
    let attempt = module_attempt("op-1");
    table.map.put(b"op-\xff", &attempt.record_value()).unwrap();

    assert!(
        table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .is_err()
    );
}

#[test]
fn every_variant_round_trips() {
    let mut attempt = module_attempt("op-variants");

    for action in ACTIONS {
        attempt.action = action;
        assert_eq!(round_trip(&attempt).action, action);
    }
    for phase in PHASES {
        attempt.phase = phase;
        assert_eq!(round_trip(&attempt).phase, phase);
    }
    for cleanup_state in CLEANUP_STATES.map(Some).into_iter().chain([None]) {
        attempt.cleanup_state = cleanup_state;
        assert_eq!(round_trip(&attempt).cleanup_state, cleanup_state);
    }
    for outcome in OUTCOMES.map(Some).into_iter().chain([None]) {
        attempt.outcome = outcome;
        assert_eq!(round_trip(&attempt).outcome, outcome);
    }
    attempt.outcome = Some(Outcome::Failed);
    for failure_kind in FAILURE_KINDS.map(Some).into_iter().chain([None]) {
        attempt.failure_kind = failure_kind;
        assert_eq!(round_trip(&attempt).failure_kind, failure_kind);
    }
    for retry_policy in [
        RetryPolicy {
            max_attempts: 5,
            attempts_made: 0,
            backoff_seconds: 30,
        },
        RetryPolicy {
            max_attempts: 5,
            attempts_made: 3,
            backoff_seconds: 30,
        },
    ] {
        attempt.retry_policy = retry_policy;
        assert_eq!(round_trip(&attempt).retry_policy, retry_policy);
    }
}

#[test]
fn terminality_tracks_outcome_and_discharge_tracks_cleanup() {
    let mut attempt = module_attempt("op-terminality");
    assert!(!attempt.is_terminal());
    assert!(!attempt.is_fully_discharged());

    attempt.cleanup_state = Some(CleanupState::PendingDeregister);
    assert!(!attempt.is_terminal());
    assert!(!attempt.is_fully_discharged());

    // A failed apply may still owe compensation: the obligation is not
    // bounded by the retry budget.
    attempt.outcome = Some(Outcome::Failed);
    assert!(attempt.is_terminal());
    assert!(!attempt.is_fully_discharged());

    attempt.cleanup_state = None;
    assert!(attempt.is_terminal());
    assert!(attempt.is_fully_discharged());
}

#[test]
fn finalizing_in_place_preserves_identity_and_resolved_build() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let started = module_attempt("op-finalize");
    table.upsert(&started).unwrap();

    let mut finalized = table.get("op-finalize").unwrap().unwrap();
    finalized.phase = Phase::Completed;
    finalized.outcome = Some(Outcome::Succeeded);
    finalized.finalized_at = Some(timestamp(1_700_000_900));
    finalized.retry_policy.attempts_made = 1;
    table.upsert(&finalized).unwrap();

    let stored = table.get("op-finalize").unwrap().unwrap();
    assert_eq!(stored.idempotency_key, started.idempotency_key);
    assert_eq!(stored.started_at, started.started_at);
    assert_eq!(stored.resolved_version, started.resolved_version);
    assert_eq!(stored.resolved_commit, started.resolved_commit);
    assert_eq!(stored.package_digest, started.package_digest);
    assert_eq!(stored.outcome, Some(Outcome::Succeeded));
    assert!(stored.is_fully_discharged());
    assert_eq!(table.iter(Direction::Forward, None).count(), 1);
}
#[test]
fn refuses_a_second_live_attempt_for_one_triple() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let first = live_attempt("op-1", HOST, TARGET, Some(1));
    table.upsert(&first).unwrap();
    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(first.clone())
    );

    let second = live_attempt("op-2", HOST, TARGET, Some(1));
    assert!(table.upsert(&second).is_err());
    assert_eq!(table.get("op-2").unwrap(), None);

    // Re-driving the attempt that holds the slot is not a second attempt.
    let mut redriven = first;
    redriven.phase = Phase::Dispatched;
    table.upsert(&redriven).unwrap();

    // The slot is free the moment its holder becomes terminal.
    let mut finished = redriven;
    finished.outcome = Some(Outcome::Succeeded);
    finished.finalized_at = Some(timestamp(1_700_000_900));
    table.upsert(&finished).unwrap();
    assert_eq!(table.live_attempt(HOST, TARGET, Some(1)).unwrap(), None);

    table.upsert(&second).unwrap();
    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(second)
    );
    assert_eq!(keys(&table, Direction::Forward, None), ["op-1", "op-2"]);
}

#[test]
fn refuses_a_second_live_attempt_racing_the_first() {
    // The guard is a read of the index entry inside the write's own
    // transaction, so it is the commit that has to reject the loser. A
    // check outside the transaction would let two racing writers both pass
    // it, which is the double-click this table exists to stop.
    for round in 0..8 {
        let test_db = TestDb::new();
        let accepted = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for n in 0..4 {
                let db = &test_db.db;
                let accepted = &accepted;
                scope.spawn(move || {
                    let table = Table::<OperationAttempt>::open(db).unwrap();
                    let attempt = live_attempt(&format!("op-{n}"), HOST, TARGET, Some(1));
                    if table.upsert(&attempt).is_ok() {
                        accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                });
            }
        });

        let table = test_db.table();
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "round {round}: more than one racing writer took the slot"
        );
        assert!(table.live_attempt(HOST, TARGET, Some(1)).unwrap().is_some());
        // The refused writers left no row behind either.
        assert_eq!(keys(&table, Direction::Forward, None).len(), 1);
    }
}

#[test]
fn a_second_instance_installs_while_the_first_one_is_running() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let first = live_attempt("op-1", HOST, TARGET, Some(1));
    let second = live_attempt("op-2", HOST, TARGET, Some(2));
    // A core component's class has no instance dimension. `None` is a slot
    // of its own, not a wildcard over the numbered ones.
    let core = live_attempt("op-3", HOST, TARGET, None);
    for attempt in [&first, &second, &core] {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(first)
    );
    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(2)).unwrap(),
        Some(second)
    );
    assert_eq!(table.live_attempt(HOST, TARGET, None).unwrap(), Some(core));
    assert_eq!(table.live_attempt(HOST, TARGET, Some(3)).unwrap(), None);
}

#[test]
fn two_hosts_run_the_same_target_at_once() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let here = live_attempt("op-1", HOST, TARGET, Some(1));
    let there = live_attempt("op-2", "host-b.example", TARGET, Some(1));
    table.upsert(&here).unwrap();
    table.upsert(&there).unwrap();

    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(here)
    );
    assert_eq!(
        table
            .live_attempt("host-b.example", TARGET, Some(1))
            .unwrap(),
        Some(there)
    );
}

#[test]
fn finalizes_an_attempt_whose_host_never_returned() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut attempt = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    attempt.started_at = timestamp(1_700_000_000);
    attempt.expires_at = timestamp(1_700_000_500);
    attempt.cleanup_state = Some(CleanupState::PendingIdentityTeardown);
    table.create_or_resolve(&attempt).unwrap();

    let instant = timestamp(1_700_000_501);
    assert_eq!(
        table.expired_attempts(instant).unwrap(),
        vec![attempt.clone()]
    );
    assert_eq!(table.sweep_expired(instant).unwrap(), 1);

    let swept = table.get(REQUEST_KEY).unwrap().unwrap();
    assert_eq!(swept.outcome, Some(Outcome::Failed));
    assert_eq!(swept.failure_kind, Some(FailureKind::NoConfirmation));
    // The sweep records the outcome and why, and nothing else.
    assert_eq!(swept.phase, attempt.phase);
    assert_eq!(swept.retry_policy, attempt.retry_policy);
    assert_eq!(swept.expires_at, attempt.expires_at);

    // The single-flight slot is free again ...
    assert_eq!(table.live_attempt(HOST, TARGET, Some(1)).unwrap(), None);
    // ... and the minted identity is still recorded as owed a teardown.
    assert_eq!(
        swept.cleanup_state,
        Some(CleanupState::PendingIdentityTeardown)
    );
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(swept.clone())
    );
    // It is terminal and not finished with, so nothing stamped it and the
    // retention sweep cannot reach it.
    assert_eq!(swept.finalized_at, None);

    // Running the sweep again over swept state finalizes nothing.
    assert_eq!(table.sweep_expired(instant).unwrap(), 0);
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(swept));
}

#[test]
fn leaves_a_deadline_that_has_not_passed_alone() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // Real time is years past these instants, so a sweep reading a clock
    // of its own would finalize this attempt on the first call.
    let mut attempt = live_attempt("op-1", HOST, TARGET, Some(1));
    attempt.expires_at = timestamp(1_700_000_500);
    table.upsert(&attempt).unwrap();

    assert_eq!(
        table.expired_attempts(timestamp(1_700_000_499)).unwrap(),
        Vec::new()
    );
    assert_eq!(table.sweep_expired(timestamp(1_700_000_499)).unwrap(), 0);
    assert_eq!(table.get("op-1").unwrap(), Some(attempt));

    // A deadline reached exactly has passed.
    assert_eq!(table.sweep_expired(timestamp(1_700_000_500)).unwrap(), 1);
    let swept = table.get("op-1").unwrap().unwrap();
    assert_eq!(swept.outcome, Some(Outcome::Failed));
    assert_eq!(swept.failure_kind, Some(FailureKind::NoConfirmation));
    // Nothing was owed, so the same write finished it with.
    assert_eq!(swept.finalized_at, Some(timestamp(1_700_000_500)));
}

#[test]
fn an_onboard_attempt_expires_by_the_same_path_as_an_install() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let onboard = onboard_attempt("op-onboard");
    let mut install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    install.expires_at = onboard.expires_at;
    table.upsert(&onboard).unwrap();
    table.create_or_resolve(&install).unwrap();

    // The deadline belongs to every action, so one sweep takes both.
    assert_eq!(table.sweep_expired(onboard.expires_at).unwrap(), 2);
    for key in ["op-onboard", REQUEST_KEY] {
        let swept = table.get(key).unwrap().unwrap();
        assert_eq!(swept.outcome, Some(Outcome::Failed));
        assert_eq!(swept.failure_kind, Some(FailureKind::NoConfirmation));
    }
    assert_eq!(
        table.get("op-onboard").unwrap().unwrap().cleanup_state,
        Some(CleanupState::PendingIdentityTeardown)
    );
}

#[test]
fn owed_cleanup_lookup_follows_the_cleanup_state() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut owing_attempt = owing(
        live_attempt("op-owing", HOST, TARGET, Some(1)),
        CleanupState::PendingDeregister,
    );
    let owes_nothing = live_attempt("op-clear", HOST, TARGET, Some(2));
    let terminal_owing = owing(
        terminal_attempt("op-terminal", HOST, TARGET, Some(3), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    for attempt in [&owing_attempt, &owes_nothing, &terminal_owing] {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(owing_attempt.clone())
    );
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(2)).unwrap(),
        None
    );
    // The obligation outlives the outcome, so a terminal row answers.
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(3)).unwrap(),
        Some(terminal_owing)
    );

    // Clearing the cleanup drops the row from the index.
    owing_attempt.cleanup_state = None;
    table.upsert(&owing_attempt).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        None
    );
}

#[test]
fn index_keys_never_collide_with_record_keys() {
    // `("ab", "c")` and `("a", "bc")` are the pair a naive concatenation
    // collides on.
    assert_ne!(
        non_terminal_key("ab", "c", Some(1)).unwrap(),
        non_terminal_key("a", "bc", Some(1)).unwrap()
    );
    assert_ne!(
        owed_cleanup_key("ab", "c", Some(1)).unwrap(),
        owed_cleanup_key("a", "bc", Some(1)).unwrap()
    );
    assert_ne!(
        latest_pointer_key("ab", "c", Some(1)).unwrap(),
        latest_pointer_key("a", "bc", Some(1)).unwrap()
    );

    let test_db = TestDb::new();
    let table = test_db.table();

    let first = owing(
        live_attempt("op-ab-c", "ab", "c", Some(1)),
        CleanupState::PendingDeregister,
    );
    let second = owing(
        live_attempt("op-a-bc", "a", "bc", Some(1)),
        CleanupState::PendingDeregister,
    );
    table.upsert(&first).unwrap();
    table.upsert(&second).unwrap();

    assert_eq!(
        table.live_attempt("ab", "c", Some(1)).unwrap(),
        Some(first.clone())
    );
    assert_eq!(
        table.live_attempt("a", "bc", Some(1)).unwrap(),
        Some(second.clone())
    );
    assert_eq!(
        table.attempt_owing_cleanup("c", "ab", Some(1)).unwrap(),
        Some(first)
    );
    assert_eq!(
        table.attempt_owing_cleanup("bc", "a", Some(1)).unwrap(),
        Some(second)
    );

    // The column family holds four keys for each attempt — the row, and
    // its three index entries — and iterating the records yields the two
    // rows alone.
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-a-bc", "op-ab-c"]
    );
    let raw = test_db.raw_keys();
    assert_eq!(raw.len(), 8);
    for key in raw {
        assert!(
            key == b"op-a-bc" || key == b"op-ab-c" || key.first() >= Some(&RESERVED),
            "a key is neither a record nor in the reserved index space: {key:?}"
        );
    }
}

#[test]
fn retention_keeps_the_attempt_the_pointer_names() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The attempt that finalized last has the lesser `started_at`, the
    // lesser `finalized_at` and the lesser idempotency key, so every
    // ordering an implementation could derive "latest" from picks the
    // other one.
    let superseded = terminal_attempt("op-z", HOST, TARGET, Some(1), 3_000, 7_000);
    let current = terminal_attempt("op-a", HOST, TARGET, Some(1), 1_000, 9_000);
    table.upsert(&superseded).unwrap();
    table.upsert(&current).unwrap();

    // A bound no attempt is within, so only the keep-rule decides.
    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 1);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-a"]);
    // The pruned row takes its index entries with it, leaving the
    // survivor's row and its `expires_at` entry.
    assert_eq!(test_db.raw_keys().len(), 2);
    assert_eq!(test_db.pointed_at_keys(), ["op-a"]);
}

#[test]
fn the_pointer_names_the_attempt_that_committed_second() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // Both triples finalize the same pair of keys in the same nanosecond,
    // and take them in opposite orders. Nothing but the commit order
    // tells the two apart, so a pointer derived from a timestamp or from
    // key order would answer the same on both.
    let at = crate::test::from_second(1_000, 123_456_789);
    let mut attempts = Vec::new();
    for (instance, keys) in [(1, ["op-a1", "op-b1"]), (2, ["op-b2", "op-a2"])] {
        for key in keys {
            let mut attempt = terminal_attempt(key, HOST, TARGET, Some(instance), 1_000, 9_000);
            attempt.finalized_at = Some(at);
            table.upsert(&attempt).unwrap();
            attempts.push(attempt);
        }
    }

    assert_eq!(
        table
            .latest_attempt(HOST, TARGET, Some(1))
            .unwrap()
            .map(|attempt| attempt.idempotency_key),
        Some("op-b1".to_string())
    );
    assert_eq!(
        table
            .latest_attempt(HOST, TARGET, Some(2))
            .unwrap()
            .map(|attempt| attempt.idempotency_key),
        Some("op-a2".to_string())
    );

    // And the keep-rule follows the pointer rather than the tie: what
    // survives a bound nothing is within is what committed second.
    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 2);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-a2", "op-b1"]);
}

#[test]
fn retention_measures_age_from_the_finalization_and_not_the_start() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The two candidates' `started_at` order is the reverse of their
    // `finalized_at` order, so an age measured from the start prunes
    // exactly the other one.
    let mut late_finish = terminal_attempt("op-late", HOST, TARGET, Some(1), 1_000, 9_000);
    late_finish.finalized_at = Some(timestamp(5_000));
    let mut early_finish = terminal_attempt("op-early", HOST, TARGET, Some(1), 4_000, 9_000);
    early_finish.finalized_at = Some(timestamp(2_000));
    let mut current = terminal_attempt("op-current", HOST, TARGET, Some(1), 4_500, 9_000);
    current.finalized_at = Some(timestamp(5_400));
    for attempt in [&late_finish, &early_finish, &current] {
        table.upsert(attempt).unwrap();
    }

    // The count bound never fires, so the age bound alone decides.
    assert_eq!(table.prune(bound(2_000, 10), timestamp(5_500)).unwrap(), 1);
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-current", "op-late"]
    );
}

#[test]
fn retention_keeps_the_current_attempt_well_past_thirty_days() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The rule this table is built to: an older terminal attempt goes 30
    // days past its finalization, and the current one never does.
    let thirty_days = RetentionBound {
        max_age: SignedDuration::from_hours(30 * 24),
        max_terminal_per_triple: usize::MAX,
    };
    let superseded = terminal_attempt("op-1-old", HOST, TARGET, Some(1), 1_000, 9_000);
    let current = terminal_attempt("op-1-current", HOST, TARGET, Some(1), 2_000, 9_000);
    // A second instance of the same module on the same host is a triple
    // of its own, and a newer attempt on `(host, target)` does not
    // collapse it away.
    let sibling = terminal_attempt("op-2-only", HOST, TARGET, Some(2), 1_000, 9_000);
    for attempt in [&superseded, &current, &sibling] {
        table.upsert(attempt).unwrap();
    }

    let a_year_on = timestamp(1_000)
        .checked_add(SignedDuration::from_hours(365 * 24))
        .unwrap();
    assert_eq!(table.prune(thirty_days, a_year_on).unwrap(), 1);
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-1-current", "op-2-only"]
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(current)
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(2)).unwrap(),
        Some(sibling)
    );
}

#[test]
fn retention_keeps_one_terminal_attempt_for_each_triple() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let owes_cleanup = owing(
        terminal_attempt("op-owing", HOST, TARGET, Some(8), 1_000, 9_000),
        CleanupState::PendingDeregister,
    );
    let attempts = [
        terminal_attempt("op-1-old", HOST, TARGET, Some(1), 1_000, 9_000),
        terminal_attempt("op-1-new", HOST, TARGET, Some(1), 2_000, 9_000),
        // A second instance of the same module on the same host keeps its
        // own record rather than collapsing into its sibling's.
        terminal_attempt("op-2-old", HOST, TARGET, Some(2), 1_000, 9_000),
        terminal_attempt("op-2-new", HOST, TARGET, Some(2), 2_000, 9_000),
        terminal_attempt("op-h2-old", "host-b.example", TARGET, Some(1), 1_000, 9_000),
        terminal_attempt("op-h2-new", "host-b.example", TARGET, Some(1), 2_000, 9_000),
        live_attempt("op-live", HOST, TARGET, Some(9)),
        owes_cleanup,
        terminal_attempt("op-owing-newer", HOST, TARGET, Some(8), 2_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 3);
    assert_eq!(
        keys(&table, Direction::Forward, None),
        [
            "op-1-new",
            "op-2-new",
            "op-h2-new",
            "op-live",
            "op-owing",
            "op-owing-newer",
        ]
    );
}

#[test]
fn retention_prunes_on_the_age_bound_alone() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // `expires_at` runs against `started_at`, so an age measured from the
    // deadline would pick the other pair.
    let attempts = [
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 7_000),
        terminal_attempt("op-2", HOST, TARGET, Some(1), 2_000, 6_000),
        terminal_attempt("op-3", HOST, TARGET, Some(1), 2_500, 5_000),
        terminal_attempt("op-4", HOST, TARGET, Some(1), 3_000, 4_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    // At the boundary: `op-3` is exactly 1,000 seconds old and stays;
    // `op-2` and `op-1` are older and go. The count bound never fires.
    assert_eq!(table.prune(bound(1_000, 10), timestamp(3_500)).unwrap(), 2);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-3", "op-4"]);
}

#[test]
fn retention_prunes_on_the_count_bound_alone() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let attempts = [
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000),
        terminal_attempt("op-2", HOST, TARGET, Some(1), 2_000, 9_000),
        terminal_attempt("op-3", HOST, TARGET, Some(1), 3_000, 9_000),
        terminal_attempt("op-4", HOST, TARGET, Some(1), 4_000, 9_000),
        // A triple holding exactly the count loses none of its attempts.
        terminal_attempt("op-5", HOST, TARGET, Some(2), 1_000, 9_000),
        terminal_attempt("op-6", HOST, TARGET, Some(2), 2_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    // The age bound never fires.
    assert_eq!(
        table.prune(bound(1_000_000, 2), timestamp(5_000)).unwrap(),
        2
    );
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-3", "op-4", "op-5", "op-6"]
    );
}

#[test]
fn retention_prunes_the_union_when_both_bounds_fire() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let attempts = [
        terminal_attempt("op-1", HOST, TARGET, Some(1), 2_000, 9_000),
        terminal_attempt("op-2", HOST, TARGET, Some(1), 3_000, 9_000),
        terminal_attempt("op-3", HOST, TARGET, Some(1), 3_500, 9_000),
        terminal_attempt("op-4", HOST, TARGET, Some(1), 4_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    // At an instant of 5,000 the age bound catches `op-2` (2,000 seconds
    // old) and `op-1` (3,000), while the count bound catches `op-1` alone.
    // What goes is the union of the two, not their intersection.
    assert_eq!(table.prune(bound(1_800, 3), timestamp(5_000)).unwrap(), 2);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-3", "op-4"]);
}

#[test]
fn retention_prunes_nothing_when_neither_bound_fires() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let attempts = [
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000),
        terminal_attempt("op-2", HOST, TARGET, Some(1), 2_000, 9_000),
        terminal_attempt("op-3", HOST, TARGET, Some(1), 3_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(
        table.prune(bound(1_000_000, 10), timestamp(5_000)).unwrap(),
        0
    );
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-1", "op-2", "op-3"]
    );
}

#[test]
fn retention_keep_rules_beat_the_bound() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let owes_cleanup = owing(
        terminal_attempt("op-owing", HOST, TARGET, Some(3), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    let attempts = [
        terminal_attempt("op-newest", HOST, TARGET, Some(1), 1_000, 9_000),
        live_attempt("op-live", HOST, TARGET, Some(2)),
        owes_cleanup,
        terminal_attempt("op-owing-newer", HOST, TARGET, Some(3), 2_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }

    // A bound every attempt is far outside, at an instant far past them
    // all: the most recent terminal attempt of each triple, the live one,
    // and the one that still owes a cleanup all survive it.
    assert_eq!(table.prune(bound(0, 0), timestamp(1_000_000)).unwrap(), 0);
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-live", "op-newest", "op-owing", "op-owing-newer"]
    );
}

/// Every system log collector row, raw, keyed by host.
fn raw_system_rows(test_db: &TestDb) -> Vec<(Vec<u8>, Vec<u8>)> {
    let cf = test_db
        .db
        .cf_handle(super::super::SYSTEM_LOG_COLLECTORS)
        .unwrap();
    test_db
        .db
        .iterator_cf(cf, IteratorMode::Start)
        .map(|entry| {
            let (key, value) = entry.unwrap();
            (key.to_vec(), value.to_vec())
        })
        .collect()
}

#[test]
fn retention_drops_the_keys_of_pruned_attempts_from_system_rows() {
    const OTHER_HOST: &str = "host-b.example";
    const UNRELATED_KEY: &str = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f";
    let test_db = TestDb::new();
    let table = test_db.table();
    let system = SystemLogCollectorTable::open(&test_db.db).unwrap();

    // `REQUEST_KEY` finalizes first and is pruned; `OTHER_REQUEST_KEY`
    // is the one the latest pointer names, and is kept.
    let pruned = terminal_attempt(REQUEST_KEY, HOST, TARGET, Some(1), 1_000, 9_000);
    let kept = terminal_attempt(OTHER_REQUEST_KEY, HOST, TARGET, Some(1), 2_000, 9_000);
    table.upsert(&pruned).unwrap();
    table.upsert(&kept).unwrap();

    system.append_install_key(HOST, REQUEST_KEY, None).unwrap();
    system
        .record_install(REQUEST_KEY, 1, "1.0.0", "c0ffee")
        .unwrap();
    system
        .append_install_key(HOST, OTHER_REQUEST_KEY, None)
        .unwrap();
    system
        .append_install_key(OTHER_HOST, UNRELATED_KEY, None)
        .unwrap();
    let other_before = system.get(OTHER_HOST).unwrap();
    let raw_other_before = raw_system_rows(&test_db)
        .into_iter()
        .find(|(key, _)| key == OTHER_HOST.as_bytes())
        .unwrap();

    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 1);
    assert_eq!(keys(&table, Direction::Forward, None), [OTHER_REQUEST_KEY]);

    // The pruned key went with its attempt; the row keeps everything else,
    // its instance and build included.
    let row = system.get(HOST).unwrap().unwrap();
    assert_eq!(row.install_keys, [OTHER_REQUEST_KEY]);
    assert_eq!(row.instance, Some(1));
    assert_eq!(row.installed_version.as_deref(), Some("1.0.0"));
    assert_eq!(row.installed_commit.as_deref(), Some("c0ffee"));
    // A row holding none of the removed keys is untouched, byte for byte.
    assert_eq!(system.get(OTHER_HOST).unwrap(), other_before);
    let raw_after = raw_system_rows(&test_db);
    assert!(raw_after.contains(&raw_other_before));

    // A second prune with the same arguments changes nothing.
    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 0);
    assert_eq!(raw_system_rows(&test_db), raw_after);
    assert_eq!(keys(&table, Direction::Forward, None), [OTHER_REQUEST_KEY]);
}

#[test]
fn retention_leaves_a_system_row_with_no_key_in_place() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let system = SystemLogCollectorTable::open(&test_db.db).unwrap();

    // The superseded attempt is pruned, and its key is the only key of
    // the host's row.
    let pruned = terminal_attempt(REQUEST_KEY, HOST, TARGET, Some(1), 1_000, 9_000);
    let current = terminal_attempt("op-current", HOST, TARGET, Some(1), 2_000, 9_000);
    table.upsert(&pruned).unwrap();
    table.upsert(&current).unwrap();
    system.append_install_key(HOST, REQUEST_KEY, None).unwrap();

    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 1);
    let row = system.get(HOST).unwrap().unwrap();
    assert_eq!(row.install_keys, Vec::<String>::new());
    assert_eq!(system.list().unwrap(), [row]);
}

#[test]
fn retention_is_idempotent_and_reads_no_clock() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let attempts = [
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000),
        terminal_attempt("op-2", HOST, TARGET, Some(1), 2_000, 9_000),
        terminal_attempt("op-3", HOST, TARGET, Some(1), 3_000, 9_000),
    ];
    for attempt in &attempts {
        table.upsert(attempt).unwrap();
    }
    let policy = bound(2_500, 10);

    // Real time is years past every one of these instants, so a prune
    // reading the wall clock would empty the triple down to its survivor
    // on the first call.
    assert_eq!(table.prune(policy, timestamp(3_000)).unwrap(), 0);
    assert_eq!(table.prune(policy, timestamp(3_000)).unwrap(), 0);
    assert_eq!(
        keys(&table, Direction::Forward, None),
        ["op-1", "op-2", "op-3"]
    );

    // Advancing the supplied instant, and nothing else, is what makes an
    // attempt eligible.
    assert_eq!(table.prune(policy, timestamp(4_000)).unwrap(), 1);
    assert_eq!(table.prune(policy, timestamp(4_000)).unwrap(), 0);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-2", "op-3"]);

    assert_eq!(table.prune(policy, timestamp(6_000)).unwrap(), 1);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-3"]);
}

#[test]
fn the_owed_cleanup_index_holds_one_entry_for_each_triple() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // What this crate asserts is what the store does when a second row
    // for one triple is written: the entry is overwritten rather than
    // queued beside the first, so the lookup always has a single row to
    // return. That a second row never arises in the first place is the
    // owed-teardown guard, and it is asserted in the repository whose
    // orchestration drives that path.
    let mut first = owing(
        terminal_attempt("op-a", HOST, TARGET, Some(1), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    let mut second = owing(
        terminal_attempt("op-b", HOST, TARGET, Some(1), 2_000, 9_000),
        CleanupState::PendingDeregister,
    );
    table.upsert(&first).unwrap();
    table.upsert(&second).unwrap();

    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(second.clone())
    );
    assert_eq!(owed_cleanup_entries(&test_db), 1);

    // Discharging the row the entry no longer names leaves it standing:
    // dropping it there would lose an obligation that is still owed.
    first.cleanup_state = None;
    first.finalized_at = Some(timestamp(3_000));
    table.upsert(&first).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(second.clone())
    );
    assert_eq!(owed_cleanup_entries(&test_db), 1);

    // Discharging the row it does name clears it.
    second.cleanup_state = None;
    second.finalized_at = Some(timestamp(4_000));
    table.upsert(&second).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        None
    );
    assert_eq!(owed_cleanup_entries(&test_db), 0);
}

#[test]
fn an_onboard_attempt_owes_its_teardown_under_an_empty_target() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // An onboarding has no package, so its `target` segment is empty. The
    // length prefix is what keeps that from swallowing the host segment
    // beside it.
    let here = onboard_attempt("op-onboard");
    let mut there = onboard_attempt("op-elsewhere");
    there.host = "other.example".to_string();
    table.upsert(&here).unwrap();
    table.upsert(&there).unwrap();

    assert_eq!(
        table.attempt_owing_cleanup("", &here.host, None).unwrap(),
        Some(here.clone())
    );
    assert_eq!(
        table.attempt_owing_cleanup("", &there.host, None).unwrap(),
        Some(there)
    );

    // Per-hostname onboard idempotency falls out of the same index: a
    // second onboarding of a host already being onboarded is refused,
    // while another host onboards alongside it.
    assert_eq!(
        table.live_attempt(&here.host, "", None).unwrap(),
        Some(here.clone())
    );
    let mut again = onboard_attempt("op-onboard-again");
    again.host.clone_from(&here.host);
    assert!(table.upsert(&again).is_err());

    // The teardown stays owed once the onboarding times out, which is what
    // blocks a re-onboard until `review` has discharged it.
    assert_eq!(table.sweep_expired(here.expires_at).unwrap(), 2);
    assert_eq!(table.live_attempt(&here.host, "", None).unwrap(), None);
    let mut owed = here;
    owed.outcome = Some(Outcome::Failed);
    owed.failure_kind = Some(FailureKind::NoConfirmation);
    assert_eq!(
        table.attempt_owing_cleanup("", &owed.host, None).unwrap(),
        Some(owed)
    );
}

#[test]
fn expired_attempts_come_back_earliest_deadline_first() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // A deadline before the epoch sorts before one after it, which the
    // two's-complement bytes would otherwise invert.
    let before_epoch = terminal_attempt("op-3", HOST, TARGET, Some(3), 1_000, -60);
    let at_epoch = terminal_attempt("op-2", HOST, TARGET, Some(2), 1_000, 0);
    let after_epoch = terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 60);
    for attempt in [&after_epoch, &at_epoch, &before_epoch] {
        table.upsert(attempt).unwrap();
    }

    assert_eq!(
        table
            .expired_attempts(timestamp(60))
            .unwrap()
            .into_iter()
            .map(|attempt| attempt.idempotency_key)
            .collect::<Vec<_>>(),
        ["op-3", "op-2", "op-1"],
        "the scan runs in deadline order, not in idempotency-key order"
    );
    // The cutoff is inclusive and stops the scan where it should.
    assert_eq!(
        table
            .expired_attempts(timestamp(0))
            .unwrap()
            .into_iter()
            .map(|attempt| attempt.idempotency_key)
            .collect::<Vec<_>>(),
        ["op-3", "op-2"]
    );
    assert_eq!(table.expired_attempts(timestamp(-61)).unwrap(), Vec::new());
}

#[test]
fn the_latest_attempt_is_one_ordered_lookup_over_three_branches() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // One triple walked through the states the three branches answer in,
    // rather than three lookups set up apart: the order is the rule, and
    // a branch tested on its own would not exercise it.
    //
    // An earlier attempt, finished with, so the pointer names it.
    let older = terminal_attempt("op-older", HOST, TARGET, Some(1), 1_000, 9_000);
    table.upsert(&older).unwrap();
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(older)
    );

    // A new attempt starts with the teardown of its minted identity armed
    // before it, so it is non-terminal and owes a cleanup at once and
    // stands under both indexes while the pointer still names the older
    // row. The first branch answers.
    let running = owing(
        live_attempt("op-newer", HOST, TARGET, Some(1)),
        CleanupState::PendingIdentityTeardown,
    );
    table.upsert(&running).unwrap();
    assert_eq!(
        table.pointed_at_key(HOST, TARGET, Some(1)).unwrap(),
        Some("op-older".to_string())
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(running.clone())
    );

    // It fails with the teardown still owed. The first branch is empty,
    // it carries no finalization instant so the pointer still names the
    // older row, and the second branch is what answers — the newer work
    // rather than the row the pointer names.
    let mut failed = running;
    failed.outcome = Some(Outcome::Failed);
    failed.failure_kind = Some(FailureKind::HostDiskSpace);
    table.upsert(&failed).unwrap();
    assert_eq!(table.live_attempt(HOST, TARGET, Some(1)).unwrap(), None);
    assert_eq!(
        table.pointed_at_key(HOST, TARGET, Some(1)).unwrap(),
        Some("op-older".to_string())
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(failed.clone())
    );

    // The teardown is discharged, which stamps the row and moves the
    // pointer in the same transaction. The first two branches are empty
    // and the pointer answers.
    let mut discharged = failed;
    discharged.cleanup_state = None;
    discharged.finalized_at = Some(timestamp(4_000));
    table.upsert(&discharged).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        None
    );
    assert_eq!(
        table.pointed_at_key(HOST, TARGET, Some(1)).unwrap(),
        Some("op-newer".to_string())
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(discharged)
    );

    // A triple nothing was ever written for has no answer at all.
    assert_eq!(table.latest_attempt(HOST, TARGET, Some(2)).unwrap(), None);
}

#[test]
fn finalization_is_stamped_exactly_when_the_attempt_is_finished_with() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // Terminal and owing nothing, but unstamped: the row would be
    // finished with and no retention clock would ever start on it.
    let mut unstamped = terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000);
    unstamped.finalized_at = None;
    assert!(table.upsert(&unstamped).is_err());

    // Stamped while still running.
    let mut running = live_attempt("op-1", HOST, TARGET, Some(1));
    running.finalized_at = Some(timestamp(1_000));
    assert!(table.upsert(&running).is_err());

    // Stamped while a teardown is still owed, which is the case the
    // distinction exists for: an apply that terminated `Failed` with work
    // outstanding is terminal and not finished with.
    let mut owing_and_stamped = owing(
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    owing_and_stamped.finalized_at = Some(timestamp(1_000));
    assert!(table.upsert(&owing_and_stamped).is_err());
    assert_eq!(table.get("op-1").unwrap(), None);

    // The same row without the stamp is accepted, is not reachable by the
    // retention sweep, and names no pointer.
    let terminal_owing = owing(
        terminal_attempt("op-1", HOST, TARGET, Some(1), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    table.upsert(&terminal_owing).unwrap();
    assert_eq!(
        table.prune(bound(0, 0), timestamp(1_000_000)).unwrap(),
        0,
        "a terminal attempt that still owes a cleanup is out of the sweep's reach"
    );
    assert_eq!(test_db.pointed_at_keys(), Vec::<String>::new());

    // Discharging the last owed item stamps it and moves the pointer, in
    // the transaction that discharges it.
    let mut discharged = terminal_owing;
    discharged.cleanup_state = None;
    discharged.finalized_at = Some(timestamp(2_000));
    table.upsert(&discharged).unwrap();
    assert_eq!(
        table.get("op-1").unwrap().unwrap().finalized_at,
        Some(timestamp(2_000))
    );
    assert_eq!(test_db.pointed_at_keys(), ["op-1"]);
}

#[test]
fn a_finalization_that_does_not_commit_leaves_neither_the_row_nor_the_pointer() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let running = live_attempt("op-1", HOST, TARGET, Some(1));
    table.upsert(&running).unwrap();

    let mut finalized = running.clone();
    finalized.outcome = Some(Outcome::Succeeded);
    finalized.finalized_at = Some(timestamp(2_000));

    // The fault, injected between the two writes the pair is made of: the
    // transaction carries both and commits neither.
    let txn = table.transaction();
    table
        .write_with_transaction(Some(&running), &finalized, &txn)
        .unwrap();
    drop(txn);

    assert_eq!(table.get("op-1").unwrap(), Some(running.clone()));
    assert!(
        test_db.pointed_at_keys().is_empty(),
        "no pointer may name an attempt whose finalization did not land"
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(running.clone())
    );

    // The same pair, committed, lands whole.
    let txn = table.transaction();
    table
        .write_with_transaction(Some(&running), &finalized, &txn)
        .unwrap();
    txn.commit().unwrap();
    assert_eq!(table.get("op-1").unwrap(), Some(finalized.clone()));
    assert_eq!(test_db.pointed_at_keys(), ["op-1"]);
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(finalized)
    );
}

#[test]
fn the_install_intent_is_stored_for_an_install_alone() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let digest = golden_intent().digest().unwrap();
    let mut install = module_attempt(REQUEST_KEY);
    install.action = Action::Install;
    install.install_intent = Some(digest);
    table.create_or_resolve(&install).unwrap();
    assert_eq!(
        table.get(REQUEST_KEY).unwrap().unwrap().install_intent,
        Some(digest)
    );
    assert_eq!(round_trip(&install), install);

    // An attempt carrying one is keyed by the request key the client
    // supplied, so a key that is not one of those is refused: nothing
    // could ever resolve the row again.
    let mut generated_key = install.clone();
    generated_key.idempotency_key = "op-install".to_string();
    generated_key.instance = Some(5);
    assert!(matches!(
        table
            .create_or_resolve(&generated_key)
            .unwrap_err()
            .downcast_ref::<RequestKeyError>(),
        Some(RequestKeyError::MalformedRequestKey { .. })
    ));

    // And an install without one is refused for the same reason from the
    // other side: nothing could compare a resubmission against it, so the
    // retry would allocate a second instance instead of returning this
    // row.
    let mut without_intent = install.clone();
    without_intent.install_intent = None;
    assert!(table.upsert(&without_intent).is_err());

    // Update, remove and onboard are keyed by a value that is unique by
    // construction, so they have nothing to compare and store none.
    for (key, action, instance) in [
        ("op-update", Action::Update, 2),
        ("op-remove", Action::Remove, 3),
        ("op-onboard", Action::Onboard, 4),
    ] {
        let mut attempt = module_attempt(key);
        attempt.action = action;
        attempt.instance = Some(instance);
        table.upsert(&attempt).unwrap();
        assert_eq!(table.get(key).unwrap().unwrap().install_intent, None);

        attempt.install_intent = Some(digest);
        assert!(table.upsert(&attempt).is_err());
    }
}

#[test]
fn the_install_intent_digest_matches_its_golden_vector() {
    // Written out byte by byte rather than derived, so a change to the
    // transcript fails here rather than in a deployment, where it would
    // turn every retry that crossed an update into a refusal.
    let mut expected = Vec::new();
    expected.extend_from_slice(b"clumit-install-intent-v1");
    expected.extend_from_slice(&[0, 0, 0, 14]);
    expected.extend_from_slice(b"host-a.example");
    expected.extend_from_slice(&[0, 0, 0, 7]);
    expected.extend_from_slice(b"giganto");
    // The selector kind, then its value as submitted.
    expected.push(0);
    expected.extend_from_slice(&[0, 0, 0, 5]);
    expected.extend_from_slice(b"1.2.3");
    // `on_failure`.
    expected.push(0);
    let prefix_without_addrs = expected.clone();
    // Two bind addresses, in ascending listener-key order rather than the
    // order they were handed over in, each rendered by `SocketAddr`'s own
    // `Display`: lowercase, compressed, and in brackets for IPv6.
    expected.extend_from_slice(&[0, 0, 0, 2]);
    expected.extend_from_slice(&[0, 0, 0, 7]);
    expected.extend_from_slice(b"graphql");
    expected.extend_from_slice(&[0, 0, 0, 16]);
    expected.extend_from_slice(b"192.168.0.1:8443");
    expected.extend_from_slice(&[0, 0, 0, 6]);
    expected.extend_from_slice(b"ingest");
    expected.extend_from_slice(&[0, 0, 0, 19]);
    expected.extend_from_slice(b"[2001:db8::1]:38370");

    let prefix = expected.clone();
    expected.extend_from_slice(&[0, 0, 0, 8]);
    expected.extend_from_slice(b"baseline");
    let intent = golden_intent();
    assert_eq!(intent.transcript().unwrap(), expected);

    let mut without_template = intent.clone();
    without_template.config_template = None;
    let mut absent = prefix;
    absent.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    assert_eq!(without_template.transcript().unwrap(), absent);

    // Both absent markers follow the request fields, with nothing after.
    without_template.bind_addrs = None;
    let mut absent_both = prefix_without_addrs.clone();
    absent_both.extend_from_slice(&[0xff; 8]);
    assert_eq!(without_template.transcript().unwrap(), absent_both);
    let mut template_without_addrs = without_template.clone();
    template_without_addrs.config_template = Some("baseline".to_string());
    let mut template_only = prefix_without_addrs;
    template_only.extend_from_slice(&[0xff; 4]);
    template_only.extend_from_slice(&[0, 0, 0, 8]);
    template_only.extend_from_slice(b"baseline");
    assert_eq!(template_without_addrs.transcript().unwrap(), template_only);
    assert_eq!(
        data_encoding::HEXLOWER.encode(&intent.digest().unwrap()),
        GOLDEN_DIGEST
    );

    // The listener order the caller used is not the transcript's, so two
    // requests naming the same listeners hash alike.
    let mut reordered = intent.clone();
    reordered.bind_addrs.as_mut().unwrap().reverse();
    assert_eq!(reordered.digest().unwrap(), intent.digest().unwrap());
}

/// Asking to run as root appends the one pinned byte to the transcript and
/// nothing else, so every digest computed before the switch still holds.
#[test]
fn the_run_as_root_install_intent_digest_matches_its_golden_vector() {
    let mut intent = golden_intent();
    assert!(!intent.run_as_root);
    let mut expected = intent.transcript().unwrap();
    assert_eq!(
        data_encoding::HEXLOWER.encode(&intent.digest().unwrap()),
        GOLDEN_DIGEST
    );

    intent.run_as_root = true;
    expected.push(0x01);
    assert_eq!(RUN_AS_ROOT_TAG, 0x01);
    assert_eq!(intent.transcript().unwrap(), expected);
    assert_eq!(
        data_encoding::HEXLOWER.encode(&intent.digest().unwrap()),
        GOLDEN_RUN_AS_ROOT_DIGEST
    );
    assert_ne!(GOLDEN_RUN_AS_ROOT_DIGEST, GOLDEN_DIGEST);

    // The byte follows an absent template the same way.
    intent.config_template = None;
    intent.bind_addrs = None;
    let transcript = intent.transcript().unwrap();
    intent.run_as_root = false;
    assert_eq!(
        transcript.strip_prefix(intent.transcript().unwrap().as_slice()),
        Some(&[0x01][..])
    );
}

/// A resubmission differing only in the switch is a different request,
/// whichever way the switch moved.
#[test]
fn a_request_key_is_refused_for_a_different_run_as_root() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for run_as_root in [false, true] {
        let mut request = golden_intent();
        request.bind_addrs = None;
        request.run_as_root = run_as_root;
        let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
        attempt.install_intent = Some(request.digest().unwrap());
        let stored = table.allocate_instance(&attempt, &request).unwrap();
        assert_eq!(
            table
                .resolve_request_key(REQUEST_KEY, &request.digest().unwrap())
                .unwrap(),
            Some(stored)
        );

        let mut changed = request.clone();
        changed.run_as_root = !run_as_root;
        assert!(matches!(
            table.resolve_request_key(REQUEST_KEY, &changed.digest().unwrap()).unwrap_err(),
            RequestKeyError::RequestKeyReused { request_key } if request_key == REQUEST_KEY
        ));
        table.delete(REQUEST_KEY).unwrap();
    }
}

/// The profile depends on the build the selector resolves to and not on the
/// request alone, so a fresh allocation has nothing to compare it against.
#[test]
fn a_fresh_allocation_does_not_compare_the_privilege_profile() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let mut request = golden_intent();
    request.bind_addrs = None;
    for privilege_profile in [Some("af-packet".to_string()), None] {
        let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
        attempt.install_intent = Some(request.digest().unwrap());
        attempt.privilege_profile = privilege_profile.clone();
        let stored = table.allocate_instance(&attempt, &request).unwrap();
        assert_eq!(stored.privilege_profile, privilege_profile);
        table.delete(REQUEST_KEY).unwrap();
    }
}

#[test]
fn no_two_requests_share_an_install_intent_digest() {
    let intent = golden_intent();
    let digest = intent.digest().unwrap();

    // `None` leaves the addresses to the component and an empty list asks
    // for none at all, so the two are different requests.
    let mut absent = intent.clone();
    absent.bind_addrs = None;
    let mut empty = intent.clone();
    empty.bind_addrs = Some(Vec::new());
    assert_ne!(absent.digest().unwrap(), empty.digest().unwrap());

    let mut other_host = intent.clone();
    other_host.host = "host-b.example".to_string();
    let mut other_target = intent.clone();
    other_target.target = "piglet".to_string();
    // The kind tag is what tells a version from a commit that reads alike.
    let mut as_commit = intent.clone();
    as_commit.selector = BuildSelector::Commit("1.2.3".to_string());
    let mut on_hold = intent.clone();
    on_hold.on_failure = OnFailure::Hold;
    let mut other_listener = intent.clone();
    other_listener.bind_addrs.as_mut().unwrap()[0].0 = "ingestion".to_string();
    let mut other_addr = intent.clone();
    other_addr.bind_addrs.as_mut().unwrap()[1].1 = "192.168.0.1:8444".parse().unwrap();
    // The length prefixes are what stop a field boundary from shifting.
    let mut shifted = intent.clone();
    shifted.host = "host-a.exampl".to_string();
    shifted.target = "egiganto".to_string();
    let mut as_root = intent.clone();
    as_root.run_as_root = true;

    let mut absent_template = intent.clone();
    absent_template.config_template = None;
    let mut empty_template = intent.clone();
    empty_template.config_template = Some(String::new());
    let mut other_template = intent.clone();
    other_template.config_template = Some("other".to_string());
    assert_ne!(
        absent_template.digest().unwrap(),
        empty_template.digest().unwrap()
    );

    for other in [
        absent_template,
        empty_template,
        other_template,
        absent,
        empty,
        other_host,
        other_target,
        as_commit,
        on_hold,
        other_listener,
        other_addr,
        shifted,
        as_root,
    ] {
        assert_ne!(other.digest().unwrap(), digest);
    }
}

#[test]
fn a_resubmitted_request_key_returns_its_attempt_or_is_refused() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let intent = golden_intent();
    let digest = intent.digest().unwrap();
    let mut other = intent.clone();
    other.selector = BuildSelector::Version("1.2.4".to_string());
    let other_digest = other.digest().unwrap();

    // A key that is not a UUIDv4 in canonical hyphenated form is refused
    // on its shape, before anything is read.
    for malformed in [
        "",
        "op-1",
        REQUEST_KEY.trim_end_matches('7'),
        &REQUEST_KEY.replace('-', ""),
        // The version nibble is not `4`.
        "9d5cb6e0-0a3f-31de-9f0a-6b0f4e5c1a27",
        // The variant nibble is none of `8`, `9`, `a` or `b`.
        "9d5cb6e0-0a3f-41de-7f0a-6b0f4e5c1a27",
        // A hyphen out of place.
        "9d5cb6e00-a3f-41de-9f0a-6b0f4e5c1a27",
        // Not a hex digit.
        "9d5cb6e0-0a3f-41de-9f0a-6b0f4e5c1a2g",
    ] {
        let error = table.resolve_request_key(malformed, &digest).unwrap_err();
        assert!(matches!(error, RequestKeyError::MalformedRequestKey { .. }));
        assert!(!error.is_retryable());
    }

    // A key nothing is held under is free, and the install proceeds.
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        None
    );

    let mut install = module_attempt(REQUEST_KEY);
    install.action = Action::Install;
    install.install_intent = Some(digest);
    table.create_or_resolve(&install).unwrap();

    // The same request returns the first attempt, which is what makes a
    // retry idempotent.
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        Some(install)
    );

    // A different one is a client bug, and sending it again would refuse
    // it again.
    let error = table
        .resolve_request_key(REQUEST_KEY, &other_digest)
        .unwrap_err();
    assert!(matches!(
        error,
        RequestKeyError::RequestKeyReused { request_key } if request_key == REQUEST_KEY
    ));
    assert!(
        !table
            .resolve_request_key(REQUEST_KEY, &other_digest)
            .unwrap_err()
            .is_retryable()
    );

    // A stored `None` presented with a digest is refused in the same way:
    // an operation that dedupes on something else has nothing to compare.
    let mut update = module_attempt(OTHER_REQUEST_KEY);
    update.action = Action::Update;
    update.instance = Some(2);
    table.upsert(&update).unwrap();
    let error = table
        .resolve_request_key(OTHER_REQUEST_KEY, &digest)
        .unwrap_err();
    assert!(matches!(error, RequestKeyError::RequestKeyReused { .. }));
    assert!(!error.is_retryable());
}

#[test]
fn an_uppercase_request_key_is_refused_on_both_paths() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let digest = golden_intent().digest().unwrap();

    // Canonical is lowercase, so an uppercase spelling of an otherwise
    // well-formed key is refused rather than admitted as a second key for
    // the one UUID.
    for uppercase in [
        REQUEST_KEY.to_uppercase(),
        // A single uppercase hex digit is enough.
        REQUEST_KEY.replace("de", "De"),
        // The variant nibble included, which this key spells `b`.
        OTHER_REQUEST_KEY.replace("-b8c9-", "-B8c9-"),
    ] {
        assert!(!is_uuid_v4(&uppercase));

        let error = table.resolve_request_key(&uppercase, &digest).unwrap_err();
        assert!(matches!(error, RequestKeyError::MalformedRequestKey { .. }));
        assert!(!error.is_retryable());

        // The write path refuses it too: a row keyed by a spelling
        // `resolve_request_key` will not take is a row no retry can find.
        let install = install_attempt(&uppercase, HOST, TARGET, Some(1));
        assert!(matches!(
            table
                .create_or_resolve(&install)
                .unwrap_err()
                .downcast_ref::<RequestKeyError>(),
            Some(RequestKeyError::MalformedRequestKey { .. })
        ));
        assert_eq!(table.get(&uppercase).unwrap(), None);
    }

    // The lowercase key holds the row, and the uppercase spelling of that
    // same UUID does not reach it.
    let install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    table.create_or_resolve(&install).unwrap();
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        Some(install)
    );
    assert!(matches!(
        table
            .resolve_request_key(&REQUEST_KEY.to_uppercase(), &digest)
            .unwrap_err(),
        RequestKeyError::MalformedRequestKey { .. }
    ));
}

#[test]
fn a_second_request_under_one_key_cannot_overwrite_the_first_attempt() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let intent = golden_intent();
    let digest = intent.digest().unwrap();
    let mut other = intent.clone();
    other.selector = BuildSelector::Version("1.2.4".to_string());
    let other_digest = other.digest().unwrap();

    let first = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    let mut second = install_attempt(REQUEST_KEY, HOST, TARGET, Some(2));
    second.install_intent = Some(other_digest);

    // The race `resolve_request_key` cannot close on its own: it answers
    // before the write and outside it, so both requests read the key while
    // nothing is held under it and both believe they are creating the row.
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        None
    );
    assert_eq!(
        table
            .resolve_request_key(REQUEST_KEY, &other_digest)
            .unwrap(),
        None
    );

    let losing = table.transaction();
    assert_eq!(table.get_for_update(REQUEST_KEY, &losing).unwrap(), None);
    assert_eq!(table.create_or_resolve(&first).unwrap(), first);

    // The write composed against that reading does not land: it read the
    // key as free and the winner has since taken it.
    table
        .write_with_transaction(None, &second, &losing)
        .unwrap();
    assert!(losing.commit().is_err());
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(first.clone()));

    // And the retry that conflict drives — which is what
    // `create_or_resolve` does on its own — refuses the second request
    // rather than replacing the row the first created, so the first
    // attempt keeps its record and the allocations that hang off it.
    let error = table.create_or_resolve(&second).unwrap_err();
    let error = error.downcast::<RequestKeyError>().unwrap();
    assert!(matches!(
        &error,
        RequestKeyError::RequestKeyReused { request_key } if request_key == REQUEST_KEY
    ));
    assert!(!error.is_retryable());
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(first.clone()));
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        Some(first.clone())
    );

    // The attempt's own re-writes carry the digest unchanged and are not
    // refused: this is the same request, still running.
    let mut progressed = first.clone();
    progressed.phase = Phase::Dispatched;
    table.upsert(&progressed).unwrap();
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(progressed));

    // A change in whether a digest is carried at all is a change of
    // action, which is a different request too.
    let mut update = module_attempt(REQUEST_KEY);
    update.instance = Some(3);
    let error = table.upsert(&update).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<RequestKeyError>(),
        Some(RequestKeyError::RequestKeyReused { .. })
    ));
}

#[test]
fn a_same_intent_retry_returns_the_first_attempt_rather_than_replacing_it() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let digest = golden_intent().digest().unwrap();

    // One request submitted twice: the same digest, and two rows composed
    // against two independent allocations of the instance number, because
    // each caller believed it was the one creating the attempt.
    let first = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    let mut second = install_attempt(REQUEST_KEY, HOST, TARGET, Some(2));
    second.started_at = timestamp(2_000);

    // Neither learns of the other from the lookup: it answers before the
    // write and outside it, so both are told the key is free.
    for _ in 0..2 {
        assert_eq!(
            table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
            None
        );
    }

    let losing = table.transaction();
    assert_eq!(table.get_for_update(REQUEST_KEY, &losing).unwrap(), None);
    assert_eq!(table.create_or_resolve(&first).unwrap(), first);

    // The write composed against that reading does not land: it read the
    // key as free and the winner has since taken it.
    table
        .write_with_transaction(None, &second, &losing)
        .unwrap();
    assert!(losing.commit().is_err());

    // The retry that conflict drives re-reads the key before anything
    // else, so the second request is answered with the attempt the first
    // created rather than overwriting it with its own allocation. An
    // equal digest returns the first attempt, which is the whole of the
    // retry guarantee — and the row, its single-flight slot and the
    // lookup all go on naming that attempt.
    assert_eq!(table.create_or_resolve(&second).unwrap(), first);
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(first.clone()));
    assert_eq!(
        table.live_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(first.clone())
    );
    assert_eq!(table.live_attempt(HOST, TARGET, Some(2)).unwrap(), None);
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        Some(first.clone())
    );

    // `upsert` carries an attempt forward and does not create one: an
    // install it finds no row under is refused, so the decision above
    // cannot be reached around by writing the row directly.
    table.delete(REQUEST_KEY).unwrap();
    assert!(table.upsert(&first).is_err());
    assert_eq!(table.get(REQUEST_KEY).unwrap(), None);
}

#[test]
fn deleting_an_attempt_leaves_the_owed_cleanup_entry_another_row_has_taken() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The owed-cleanup key is the triple alone, so the second attempt's
    // entry replaces the first's. Deleting the first must not take the
    // entry the second now holds with it: the row would still record the
    // obligation while nothing could find it.
    let first = owing(
        terminal_attempt("op-first", HOST, TARGET, Some(1), 1_000, 9_000),
        CleanupState::PendingIdentityTeardown,
    );
    let second = owing(
        terminal_attempt("op-second", HOST, TARGET, Some(1), 2_000, 9_000),
        CleanupState::PendingDeregister,
    );
    table.upsert(&first).unwrap();
    table.upsert(&second).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(second.clone())
    );

    table.delete("op-first").unwrap();
    assert_eq!(table.get("op-first").unwrap(), None);
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(second)
    );
    assert_eq!(owed_cleanup_entries(&test_db), 1);
}

#[test]
fn two_addresses_under_one_listener_key_are_ordered_by_the_address_too() {
    // The listener keys tie, so an order taken from them alone would
    // leave the transcript in the caller's order, and the same request
    // sent twice would be free to hash differently.
    let mut intent = golden_intent();
    intent.bind_addrs = Some(vec![
        ("ingest".to_string(), "192.168.0.2:38370".parse().unwrap()),
        ("ingest".to_string(), "192.168.0.1:38370".parse().unwrap()),
    ]);
    let mut reordered = intent.clone();
    reordered.bind_addrs.as_mut().unwrap().reverse();
    assert_eq!(intent.digest().unwrap(), reordered.digest().unwrap());
}

#[test]
fn moving_a_finalized_attempt_off_a_triple_takes_its_pointer_with_it() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The instance is what the allocating call fills in, so a row can
    // come to name another triple. The pointer it stamped on the triple
    // it left would otherwise go on naming it, and a lookup there would
    // answer with a row whose own fields name a different triple.
    let finalized = terminal_attempt("op-move", HOST, TARGET, Some(1), 1_000, 9_000);
    table.upsert(&finalized).unwrap();
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(finalized.clone())
    );

    let mut moved = finalized.clone();
    moved.instance = Some(2);
    table.upsert(&moved).unwrap();

    assert_eq!(table.latest_attempt(HOST, TARGET, Some(1)).unwrap(), None);
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(2)).unwrap(),
        Some(moved)
    );
    assert_eq!(test_db.pointed_at_keys(), vec!["op-move".to_string()]);

    // The pointer another attempt has since taken is not this one's to
    // drop: the entry goes only while it still names the row moving off
    // the triple, so a later finalization there stays findable.
    let sibling = terminal_attempt("op-sibling", HOST, TARGET, Some(2), 3_000, 9_000);
    table.upsert(&sibling).unwrap();
    let mut away = table.get("op-move").unwrap().unwrap();
    away.instance = Some(3);
    table.upsert(&away).unwrap();
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(2)).unwrap(),
        Some(sibling)
    );
}

#[test]
fn re_writing_an_older_finalized_attempt_leaves_the_pointer_where_it_is() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // The pointer moves on the write that finalizes, and a row finalized
    // earlier can be written again — a replayed upsert, a field corrected
    // after the fact. Neither finalizes anything, so neither may take the
    // triple back from the attempt that finalized after it.
    let superseded = terminal_attempt("op-a", HOST, TARGET, Some(1), 1_000, 9_000);
    let current = terminal_attempt("op-b", HOST, TARGET, Some(1), 2_000, 9_000);
    table.upsert(&superseded).unwrap();
    table.upsert(&current).unwrap();
    assert_eq!(test_db.pointed_at_keys(), ["op-b"]);

    table.upsert(&superseded).unwrap();
    let mut amended = superseded.clone();
    amended.expires_at = timestamp(11_000);
    table.upsert(&amended).unwrap();

    assert_eq!(test_db.pointed_at_keys(), ["op-b"]);
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(current)
    );
    // And retention keeps what the pointer names, not what was written
    // last: a bound nothing is within leaves the later finalization.
    assert_eq!(table.prune(bound(0, 0), timestamp(12_000)).unwrap(), 1);
    assert_eq!(keys(&table, Direction::Forward, None), ["op-b"]);
}

#[test]
fn the_dedupe_guarantee_ends_where_retention_does() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // There is no tombstone: a client replaying a request after its row is
    // gone gets a new install rather than a refusal.
    let digest = golden_intent().digest().unwrap();
    let mut superseded = terminal_attempt(REQUEST_KEY, HOST, TARGET, Some(1), 1_000, 9_000);
    superseded.action = Action::Install;
    superseded.install_intent = Some(digest);
    let current = terminal_attempt(OTHER_REQUEST_KEY, HOST, TARGET, Some(1), 2_000, 9_000);
    table.create_or_resolve(&superseded).unwrap();
    table.upsert(&current).unwrap();

    assert!(
        table
            .resolve_request_key(REQUEST_KEY, &digest)
            .unwrap()
            .is_some()
    );
    assert_eq!(table.prune(bound(0, 0), timestamp(10_000)).unwrap(), 1);
    assert_eq!(
        table.resolve_request_key(REQUEST_KEY, &digest).unwrap(),
        None
    );
}

/// The stored byte of every failure kind is its variant index, 0 through
/// 13 in declaration order, and *not* its `#[repr(u8)]` discriminant.
/// review-web mirrors this enum one for one, so the bytes are a contract
/// beyond this crate.
#[test]
fn failure_kind_stored_bytes_are_pinned() {
    let expected: [(FailureKind, &[u8]); 14] = [
        (FailureKind::HostDiskSpace, &[0]),
        (FailureKind::HostAgentUnsupported, &[1]),
        (FailureKind::HostNotPrepared, &[2]),
        (FailureKind::UnmanagedInstance, &[3]),
        (FailureKind::ServiceFailed, &[4]),
        (FailureKind::NotApplied, &[5]),
        (FailureKind::TrustAnchorRefused, &[6]),
        (FailureKind::BuildNotServable, &[7]),
        (FailureKind::NoConfirmation, &[8]),
        (FailureKind::Other, &[9]),
        (FailureKind::PortInUse, &[10]),
        (FailureKind::ServiceAccountConflict, &[11]),
        (FailureKind::NamespaceRootUnexpected, &[12]),
        (FailureKind::ManagedSecretsLost, &[13]),
    ];
    for (kind, bytes) in expected {
        assert_eq!(crate::tables::serialize(&kind).unwrap(), bytes);
    }
    let discriminants = FAILURE_KINDS.map(|kind| kind as u8);
    assert_eq!(
        discriminants,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    );
}

/// The stored byte of every action is its variant index, so an action is
/// only ever appended: [`Action::ApplyConfig`] follows [`Action::Onboard`]
/// and every existing action keeps its byte.
#[test]
fn action_stored_bytes_are_pinned() {
    let expected: [(Action, &[u8], u8); 5] = [
        (Action::Install, &[0], 1),
        (Action::Update, &[1], 2),
        (Action::Remove, &[2], 3),
        (Action::Onboard, &[3], 4),
        (Action::ApplyConfig, &[4], 5),
    ];
    for (action, bytes, discriminant) in expected {
        assert_eq!(crate::tables::serialize(&action).unwrap(), bytes);
        assert_eq!(action as u8, discriminant);
    }
}

/// Every failure kind, old and new, finalizes an attempt that round-trips
/// through the table, latest pointer included.
#[test]
fn every_failure_kind_finalizes_an_attempt_through_the_table() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for (instance, kind) in (1..).zip(FAILURE_KINDS) {
        let key = format!("op-kind-{instance}");
        let live = live_attempt(&key, HOST, TARGET, Some(instance));
        table.upsert(&live).unwrap();

        let mut failed = live;
        failed.phase = Phase::Completed;
        failed.outcome = Some(Outcome::Failed);
        failed.failure_kind = Some(kind);
        failed.finalized_at = Some(timestamp(1_700_000_900));
        table.upsert(&failed).unwrap();
        assert_eq!(table.get(&key).unwrap(), Some(failed.clone()));
        assert_eq!(
            table.latest_attempt(HOST, TARGET, Some(instance)).unwrap(),
            Some(failed)
        );
    }
}

/// Everything a refused write must leave as it was: the row, every key in
/// the column family, and every latest pointer.
fn snapshot(
    test_db: &TestDb,
    idempotency_key: &str,
) -> (Option<OperationAttempt>, Vec<Vec<u8>>, Vec<String>) {
    (
        test_db.table().get(idempotency_key).unwrap(),
        test_db.raw_keys(),
        test_db.pointed_at_keys(),
    )
}

#[test]
fn a_failure_kind_is_carried_exactly_when_the_outcome_is_failed() {
    let test_db = TestDb::new();
    let table = test_db.table();

    // A finished row elsewhere, so the latest pointers are not empty and a
    // refusal that disturbed them would show.
    table
        .upsert(&terminal_attempt(
            "op-elsewhere",
            HOST,
            TARGET,
            Some(2),
            1_000,
            9_000,
        ))
        .unwrap();
    let live = live_attempt("op-kind", HOST, TARGET, Some(1));
    table.upsert(&live).unwrap();
    let before = snapshot(&test_db, "op-kind");

    // `Failed` with no kind is refused.
    let mut failed = live.clone();
    failed.phase = Phase::Completed;
    failed.outcome = Some(Outcome::Failed);
    failed.finalized_at = Some(timestamp(1_700_000_900));
    assert!(table.upsert(&failed).is_err());
    assert_eq!(snapshot(&test_db, "op-kind"), before);

    // A kind under any other outcome is refused, and so is one on a row
    // that is not terminal at all.
    for outcome in [
        Some(Outcome::Succeeded),
        Some(Outcome::RolledBack),
        Some(Outcome::Cancelled),
        None,
    ] {
        let mut refused = live.clone();
        refused.outcome = outcome;
        if outcome.is_some() {
            refused.phase = Phase::Completed;
            refused.finalized_at = Some(timestamp(1_700_000_900));
        }
        refused.failure_kind = Some(FailureKind::Other);
        assert!(table.upsert(&refused).is_err(), "{outcome:?}");
        assert_eq!(snapshot(&test_db, "op-kind"), before, "{outcome:?}");
    }

    // An install created under its request key is held to the same rule.
    let mut install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(3));
    install.failure_kind = Some(FailureKind::HostNotPrepared);
    let before_install = snapshot(&test_db, REQUEST_KEY);
    assert!(table.create_or_resolve(&install).is_err());
    assert_eq!(snapshot(&test_db, REQUEST_KEY), before_install);
    assert_eq!(before_install.0, None);

    // `Failed` with a kind is accepted, whichever kind it is, and reads
    // back through the table as written. Changing the kind of a row
    // already `Failed` is not refused: which kind stands is the caller's.
    for kind in FAILURE_KINDS {
        let mut accepted = failed.clone();
        accepted.failure_kind = Some(kind);
        table.upsert(&accepted).unwrap();
        assert_eq!(table.get("op-kind").unwrap(), Some(accepted));
    }
}

#[test]
fn a_discharge_carries_the_failure_kind_forward() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut failed = owing(
        live_attempt("op-failed", HOST, TARGET, Some(1)),
        CleanupState::PendingDeregister,
    );
    failed.phase = Phase::Completed;
    failed.outcome = Some(Outcome::Failed);
    failed.failure_kind = Some(FailureKind::HostDiskSpace);
    table.upsert(&failed).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(failed.clone())
    );
    assert_eq!(table.pointed_at_key(HOST, TARGET, Some(1)).unwrap(), None);

    // A discharge that drops the kind is refused, and the owed entry stays.
    let mut discharged = failed.clone();
    discharged.cleanup_state = None;
    discharged.finalized_at = Some(timestamp(1_700_000_900));
    let mut dropped = discharged.clone();
    dropped.failure_kind = None;
    let before = snapshot(&test_db, "op-failed");
    assert!(table.upsert(&dropped).is_err());
    assert_eq!(snapshot(&test_db, "op-failed"), before);
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(failed)
    );

    // The same discharge keeping the kind is accepted, and moves the
    // pointer.
    table.upsert(&discharged).unwrap();
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        None
    );
    assert_eq!(
        table.pointed_at_key(HOST, TARGET, Some(1)).unwrap(),
        Some("op-failed".to_string())
    );
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(discharged)
    );
}

#[test]
fn an_expired_attempt_owing_a_cleanup_is_discharged_with_its_kind() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let attempt = owing(
        live_attempt("op-expired", HOST, TARGET, Some(1)),
        CleanupState::PendingDeregister,
    );
    table.upsert(&attempt).unwrap();
    assert_eq!(table.sweep_expired(attempt.expires_at).unwrap(), 1);

    let swept = table.get("op-expired").unwrap().unwrap();
    assert_eq!(swept.failure_kind, Some(FailureKind::NoConfirmation));
    assert_eq!(swept.finalized_at, None);
    assert_eq!(
        table.attempt_owing_cleanup(TARGET, HOST, Some(1)).unwrap(),
        Some(swept.clone())
    );

    let mut discharged = swept;
    discharged.cleanup_state = None;
    discharged.finalized_at = Some(timestamp(1_700_090_000));
    table.upsert(&discharged).unwrap();
    assert_eq!(
        table.latest_attempt(HOST, TARGET, Some(1)).unwrap(),
        Some(discharged)
    );
}

#[test]
fn the_sweep_leaves_the_kind_of_an_attempt_already_failed() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let mut failed = live_attempt("op-failed", HOST, TARGET, Some(1));
    failed.phase = Phase::Completed;
    failed.outcome = Some(Outcome::Failed);
    failed.failure_kind = Some(FailureKind::ServiceFailed);
    failed.finalized_at = Some(timestamp(1_700_000_900));
    table.upsert(&failed).unwrap();

    // Its deadline passes later; the sweep finalizes nothing, and the kind
    // the caller wrote stands.
    assert_eq!(table.sweep_expired(failed.expires_at).unwrap(), 0);
    let stored = table.get("op-failed").unwrap().unwrap();
    assert_eq!(stored.failure_kind, Some(FailureKind::ServiceFailed));
    assert_eq!(stored, failed);
}

#[test]
fn configuration_templates_round_trip_verbatim_for_installs() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for config_template in [Some("baseline".to_string()), Some(String::new()), None] {
        let mut attempt = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
        attempt.config_template = config_template;
        table.create_or_resolve(&attempt).unwrap();
        table.upsert(&attempt).unwrap();
        assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(attempt));
        table.delete(REQUEST_KEY).unwrap();
    }
}

#[test]
fn privilege_profiles_round_trip_verbatim_for_installs_and_updates() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for privilege_profile in [
        Some("af-packet".to_string()),
        Some("not a profile".to_string()),
        Some(String::new()),
        None,
    ] {
        let mut install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
        install.privilege_profile = privilege_profile.clone();
        table.create_or_resolve(&install).unwrap();
        table.upsert(&install).unwrap();
        assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(install));
        table.delete(REQUEST_KEY).unwrap();

        let mut update = module_attempt("op-update");
        assert_eq!(update.action, Action::Update);
        update.privilege_profile = privilege_profile;
        table.upsert(&update).unwrap();
        assert_eq!(table.get("op-update").unwrap(), Some(update));
        table.delete("op-update").unwrap();
    }
}

#[test]
fn privilege_profiles_are_carried_only_by_installs_and_updates() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for action in [Action::Remove, Action::Onboard] {
        let mut attempt = module_attempt("op-profile");
        attempt.action = action;
        table.upsert(&attempt).unwrap();
        let before = snapshot(&test_db, "op-profile");

        attempt.privilege_profile = Some("root".to_string());
        let error = table.upsert(&attempt).unwrap_err().to_string();
        assert!(error.contains("op-profile"), "{error}");
        assert!(error.contains("privilege profile"), "{error}");
        assert_eq!(snapshot(&test_db, "op-profile"), before);
        table.delete("op-profile").unwrap();
    }
}

#[test]
fn configuration_templates_are_carried_only_by_installs() {
    let test_db = TestDb::new();
    let table = test_db.table();
    table
        .upsert(&terminal_attempt(
            "op-elsewhere",
            HOST,
            TARGET,
            Some(9),
            1_000,
            9_000,
        ))
        .unwrap();
    for action in [Action::Update, Action::Remove, Action::Onboard] {
        let mut attempt = module_attempt("op-template");
        attempt.action = action;
        table.upsert(&attempt).unwrap();
        let before = snapshot(&test_db, "op-template");
        attempt.config_template = Some("baseline".to_string());
        let error = table.upsert(&attempt).unwrap_err().to_string();
        assert!(error.contains("configuration template"), "{error}");
        assert_eq!(snapshot(&test_db, "op-template"), before);
        table.delete("op-template").unwrap();
    }
}

#[test]
fn changing_a_template_reuses_the_request_key() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for initial in [Some("baseline".to_string()), None] {
        let mut request = golden_intent();
        request.bind_addrs = None;
        request.config_template = initial;
        let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
        attempt.install_intent = Some(request.digest().unwrap());
        attempt.config_template = request.config_template.clone();
        let stored = table.allocate_instance(&attempt, &request).unwrap();
        assert_eq!(
            table
                .resolve_request_key(REQUEST_KEY, &request.digest().unwrap())
                .unwrap(),
            Some(stored.clone())
        );
        for other in [
            Some("different".to_string()),
            None,
            Some("baseline".to_string()),
        ] {
            if other == request.config_template {
                continue;
            }
            let mut changed = request.clone();
            changed.config_template = other;
            assert!(matches!(
                table.resolve_request_key(REQUEST_KEY, &changed.digest().unwrap()).unwrap_err(),
                RequestKeyError::RequestKeyReused { request_key } if request_key == REQUEST_KEY
            ));
            // A known key returns the recorded row before checking the request.
            assert_eq!(table.allocate_instance(&attempt, &changed).unwrap(), stored);
            assert_eq!(
                table
                    .allocate_instance_and_addrs(&attempt, &changed, &[])
                    .unwrap(),
                stored
            );
        }
        table.delete(REQUEST_KEY).unwrap();
    }
}

/// Verifies that neither allocator nor either port index took anything.
fn assert_no_allocations(test_db: &TestDb) {
    for family in [
        super::super::INSTANCE_ALLOCATIONS,
        super::super::PORT_ALLOCATIONS,
        super::super::PORT_ALLOCATIONS_BY_ATTEMPT,
        super::super::PORT_ALLOCATIONS_BY_INSTANCE,
    ] {
        let cf = test_db.db.cf_handle(family).unwrap();
        assert!(
            test_db
                .db
                .iterator_cf(cf, IteratorMode::Start)
                .next()
                .is_none(),
            "{family}"
        );
    }
}

#[test]
fn a_fresh_allocation_ties_the_template_to_the_attempt() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for (recorded, presented) in [
        (None, Some("baseline")),
        (Some("baseline"), None),
        (Some("baseline"), Some("different")),
    ] {
        let mut request = golden_intent();
        request.config_template = presented.map(str::to_string);
        let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
        attempt.install_intent = Some(request.digest().unwrap());
        attempt.config_template = recorded.map(str::to_string);
        let before = snapshot(&test_db, REQUEST_KEY);
        let error = table
            .allocate_instance(&attempt, &request)
            .unwrap_err()
            .to_string();
        assert!(error.contains(REQUEST_KEY), "{error}");
        assert!(
            error.contains("records a configuration template other than"),
            "{error}"
        );
        assert!(!error.contains("records the digest"), "{error}");
        assert_eq!(snapshot(&test_db, REQUEST_KEY), before);
        assert_no_allocations(&test_db);
    }

    let mut request = golden_intent();
    let binding = ListenerBinding {
        listener_key: "ingest".to_string(),
        transport: ListenerTransport::Tcp,
        addr: "127.0.0.1:38370".parse().unwrap(),
    };
    request.bind_addrs = Some(vec![(binding.listener_key.clone(), binding.addr)]);
    let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
    attempt.install_intent = Some(request.digest().unwrap());
    attempt.config_template = None;
    let before = snapshot(&test_db, REQUEST_KEY);
    let error = table
        .allocate_instance_and_addrs(&attempt, &request, &[binding])
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("records a configuration template other than"),
        "{error}"
    );
    assert!(error.contains(REQUEST_KEY), "{error}");
    assert!(!error.contains("records the digest"), "{error}");
    assert_eq!(snapshot(&test_db, REQUEST_KEY), before);
    assert_no_allocations(&test_db);
}

/// Holds the live record value of a fully populated attempt to the literal
/// bytes of `operation_attempt_v0_62_literal.bin`, so any change to the
/// stored layout or its encoding fails here.
#[test]
fn pinned_v0_62_layout_matches_the_live_value() {
    let mut attempt = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
    attempt.cleanup_state = Some(CleanupState::PendingDeregister);
    attempt.phase = Phase::AwaitingReport;
    attempt.outcome = Some(Outcome::Failed);
    attempt.started_at = "1969-12-31T23:59:59.5Z".parse().unwrap();
    attempt.finalized_at = Some("2024-06-15T12:30:45.1Z".parse().unwrap());
    attempt.backup_id = Some(9);
    attempt.pre_update_version = Some("0.47.0".to_string());
    attempt.privilege_profile = Some("replay".to_string());
    attempt.config_template = Some("baseline".to_string());
    attempt.failure_kind = Some(FailureKind::TrustAnchorRefused);
    attempt.managed_secrets = vec![
        ManagedSecretRecord {
            name: "tunnel.json".to_string(),
            size: 312,
        },
        ManagedSecretRecord {
            name: "cert.pem".to_string(),
            size: u32::MAX,
        },
    ];
    attempt.managed_config_digest = Some("sha256:0123abcd".to_string());
    // An install answers no apply result.
    assert_eq!(attempt.apply_result, None);
    assert_eq!(
        attempt.record_value(),
        include_bytes!("../../../tests/fixtures/operation_attempt_v0_62_literal.bin")
    );
}

/// The `expires_at` key of a pre-1970 deadline keeps the bytes the table
/// has always written: the floored seconds with the sign bit flipped, then
/// the nonnegative subsecond nanoseconds.
#[test]
fn expires_at_key_of_a_pre_1970_deadline_keeps_its_bytes() {
    let at: Timestamp = "1969-12-31T23:59:59.5Z".parse().unwrap();
    assert_eq!(
        timestamp_bytes(at),
        [
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1d, 0xcd, 0x65, 0x00
        ]
    );
    let mut attempt = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
    attempt.expires_at = "1965-10-15T12:34:56.123456789Z".parse().unwrap();
    let mut expected = vec![EXPIRES_AT];
    // -132_924_304 seconds and 123_456_789 nanoseconds.
    expected.extend_from_slice(&[0x7f, 0xff, 0xff, 0xff, 0xf8, 0x13, 0xbc, 0x70]);
    expected.extend_from_slice(&123_456_789_u32.to_be_bytes());
    push_segment(&mut expected, REQUEST_KEY, KEY_SEGMENT_CONTEXT).unwrap();
    assert_eq!(expires_at_key(&attempt).unwrap(), expected);
}

/// A deadline past the `i64` nanosecond range is stored saturated, and
/// its `expires_at` key is built from the stored value, so the key a
/// deletion recomputes from the record is the one the insert wrote. A
/// sweep at the end of the range finds the attempt.
#[test]
fn a_deadline_past_the_i64_range_is_indexed_as_stored() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let far_future: Timestamp = "2300-01-01T00:00:00Z".parse().unwrap();
    let end_of_range = crate::timestamp::from_i64_nanos(i64::MAX).unwrap();
    let expiry_keys = |test_db: &TestDb| -> Vec<Vec<u8>> {
        test_db
            .raw_keys()
            .into_iter()
            .filter(|key| key.first() == Some(&EXPIRES_AT))
            .collect()
    };

    let mut attempt = live_attempt("op-far", HOST, TARGET, Some(1));
    attempt.expires_at = far_future;
    table.upsert(&attempt).unwrap();
    let stored = table.get("op-far").unwrap().unwrap();
    assert_eq!(stored.expires_at, end_of_range);
    assert_eq!(expiry_keys(&test_db), [expires_at_key(&stored).unwrap()]);
    assert_eq!(
        expires_at_key(&attempt).unwrap(),
        expires_at_key(&stored).unwrap()
    );
    assert_eq!(
        table.expired_attempts(far_future).unwrap(),
        vec![stored.clone()]
    );

    table.delete("op-far").unwrap();
    assert_eq!(expiry_keys(&test_db), Vec::<Vec<u8>>::new());

    table.upsert(&attempt).unwrap();
    assert_eq!(table.sweep_expired(end_of_range).unwrap(), 1);
}

/// A deadline before the `i64` nanosecond range is stored at its start,
/// and has not passed at an instant before that start, however far the
/// requested deadline lay in the past.
#[test]
fn a_cutoff_before_the_i64_range_finds_no_attempt() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let start_of_range = crate::timestamp::from_i64_nanos(i64::MIN).unwrap();
    let just_before = start_of_range
        .checked_sub(jiff::SignedDuration::from_nanos(1))
        .unwrap();

    let mut attempt = live_attempt("op-past", HOST, TARGET, Some(1));
    attempt.expires_at = "1600-06-01T00:00:00Z".parse().unwrap();
    table.upsert(&attempt).unwrap();
    let stored = table.get("op-past").unwrap().unwrap();
    assert_eq!(stored.expires_at, start_of_range);

    let far_past: Timestamp = "1600-01-01T00:00:00Z".parse().unwrap();
    assert_eq!(table.expired_attempts(far_past).unwrap(), Vec::new());
    assert_eq!(table.expired_attempts(just_before).unwrap(), Vec::new());
    assert_eq!(
        table.expired_attempts(start_of_range).unwrap(),
        vec![stored]
    );
    assert_eq!(table.sweep_expired(just_before).unwrap(), 0);
}

/// The attempt a create returns carries the timestamps the store holds,
/// so the create, a later lookup and a retry of the create all agree for
/// a deadline past the `i64` nanosecond range.
#[test]
fn a_created_attempt_is_returned_as_stored() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let far_future: Timestamp = "2300-01-01T00:00:00Z".parse().unwrap();
    let end_of_range = crate::timestamp::from_i64_nanos(i64::MAX).unwrap();

    let mut attempt = install_attempt(REQUEST_KEY, HOST, TARGET, Some(1));
    attempt.expires_at = far_future;
    let created = table.create_or_resolve(&attempt).unwrap();
    assert_eq!(created.expires_at, end_of_range);
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(created.clone()));
    assert_eq!(table.create_or_resolve(&attempt).unwrap(), created);
}

/// The attempt an allocation returns carries the timestamps the store
/// holds, so the allocation, a later lookup and a retry of the allocation
/// all agree for a deadline past the `i64` nanosecond range.
#[test]
fn an_allocated_attempt_is_returned_as_stored() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let far_future: Timestamp = "2300-01-01T00:00:00Z".parse().unwrap();
    let end_of_range = crate::timestamp::from_i64_nanos(i64::MAX).unwrap();

    let mut request = golden_intent();
    request.bind_addrs = None;
    let mut attempt = install_attempt(REQUEST_KEY, &request.host, &request.target, None);
    attempt.install_intent = Some(request.digest().unwrap());
    attempt.expires_at = far_future;
    let allocated = table.allocate_instance(&attempt, &request).unwrap();
    assert_eq!(allocated.expires_at, end_of_range);
    assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(allocated.clone()));
    assert_eq!(
        table.allocate_instance(&attempt, &request).unwrap(),
        allocated
    );
}

/// An apply-config attempt: a host, target and instance like an update, no
/// package, and the managed config it sends.
fn apply_config_attempt(idempotency_key: &str) -> OperationAttempt {
    let mut attempt = live_attempt(idempotency_key, HOST, "siro", Some(1));
    attempt.action = Action::ApplyConfig;
    attempt.package_digest = String::new();
    attempt.resolved_version = String::new();
    attempt.resolved_commit = String::new();
    attempt.managed_secrets = vec![
        ManagedSecretRecord {
            name: "siro.key".to_string(),
            size: 1_675,
        },
        ManagedSecretRecord {
            name: "siro.crt".to_string(),
            size: 0,
        },
    ];
    attempt.managed_config_digest = Some("sha256:5150".to_string());
    attempt
}

#[test]
fn an_apply_config_attempt_takes_part_in_the_indexes_and_the_pointer() {
    let test_db = TestDb::new();
    let table = test_db.table();

    let live = apply_config_attempt("op-apply");
    table.upsert(&live).unwrap();
    assert_eq!(table.get("op-apply").unwrap(), Some(live.clone()));
    assert_eq!(round_trip(&live), live);
    assert_eq!(
        table.live_attempt(HOST, "siro", Some(1)).unwrap(),
        Some(live.clone())
    );
    assert_eq!(
        table.expired_attempts(live.expires_at).unwrap(),
        vec![live.clone()]
    );
    assert_eq!(table.pointed_at_key(HOST, "siro", Some(1)).unwrap(), None);

    // A second live attempt on its triple is refused, as for any action.
    let mut second = module_attempt("op-second");
    second.target = "siro".to_string();
    assert!(table.upsert(&second).is_err());

    let mut finalized = live;
    finalized.phase = Phase::Completed;
    finalized.outcome = Some(Outcome::Succeeded);
    finalized.finalized_at = Some(timestamp(1_700_000_900));
    finalized.apply_result = Some("APPLIED".to_string());
    table.upsert(&finalized).unwrap();
    assert_eq!(table.get("op-apply").unwrap(), Some(finalized.clone()));
    assert_eq!(table.live_attempt(HOST, "siro", Some(1)).unwrap(), None);
    assert_eq!(
        table.pointed_at_key(HOST, "siro", Some(1)).unwrap(),
        Some("op-apply".to_string())
    );
    assert_eq!(
        table.latest_attempt(HOST, "siro", Some(1)).unwrap(),
        Some(finalized)
    );
}

#[test]
fn an_apply_config_attempt_refuses_what_only_installs_and_updates_send() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let attempt = apply_config_attempt("op-apply");
    table.upsert(&attempt).unwrap();
    let before = snapshot(&test_db, "op-apply");

    let mut with_intent = attempt.clone();
    with_intent.install_intent = Some(golden_intent().digest().unwrap());
    let mut with_template = attempt.clone();
    with_template.config_template = Some("baseline".to_string());
    let mut with_profile = attempt;
    with_profile.privilege_profile = Some("root".to_string());
    for refused in [with_intent, with_template, with_profile] {
        assert!(table.upsert(&refused).is_err(), "{refused:?}");
        assert_eq!(snapshot(&test_db, "op-apply"), before);
    }
}

#[test]
fn an_apply_result_is_carried_only_by_an_apply_config() {
    let test_db = TestDb::new();
    let table = test_db.table();

    for apply_result in ["APPLIED", "UNCHANGED", ""] {
        let mut terminal = apply_config_attempt("op-apply");
        terminal.phase = Phase::Completed;
        terminal.outcome = Some(Outcome::Succeeded);
        terminal.finalized_at = Some(timestamp(1_700_000_900));
        terminal.apply_result = Some(apply_result.to_string());
        table.upsert(&terminal).unwrap();
        assert_eq!(table.get("op-apply").unwrap(), Some(terminal.clone()));
        assert_eq!(round_trip(&terminal), terminal);
        table.delete("op-apply").unwrap();
    }

    for action in [Action::Update, Action::Remove, Action::Onboard] {
        let mut attempt = module_attempt("op-result");
        attempt.action = action;
        table.upsert(&attempt).unwrap();
        let before = snapshot(&test_db, "op-result");
        attempt.apply_result = Some("APPLIED".to_string());
        let error = table.upsert(&attempt).unwrap_err().to_string();
        assert!(error.contains("op-result"), "{error}");
        assert!(error.contains("apply result"), "{error}");
        assert_eq!(snapshot(&test_db, "op-result"), before);
        table.delete("op-result").unwrap();
    }

    let mut install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
    install.apply_result = Some("APPLIED".to_string());
    let before = snapshot(&test_db, REQUEST_KEY);
    let error = table.create_or_resolve(&install).unwrap_err().to_string();
    assert!(error.contains("apply result"), "{error}");
    assert_eq!(snapshot(&test_db, REQUEST_KEY), before);
    assert_eq!(before.0, None);
}

#[test]
fn managed_secrets_and_config_digests_round_trip_for_installs_and_updates() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let secrets = vec![
        ManagedSecretRecord {
            name: "b.key".to_string(),
            size: 42,
        },
        ManagedSecretRecord {
            name: String::new(),
            size: 0,
        },
        ManagedSecretRecord {
            name: "a.key".to_string(),
            size: u32::MAX,
        },
    ];
    for (managed_secrets, managed_config_digest) in [
        (secrets.clone(), Some("sha256:abcd".to_string())),
        (secrets, None),
        (Vec::new(), Some("not a digest".to_string())),
        (Vec::new(), None),
    ] {
        let mut install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
        install.managed_secrets.clone_from(&managed_secrets);
        install
            .managed_config_digest
            .clone_from(&managed_config_digest);
        table.create_or_resolve(&install).unwrap();
        table.upsert(&install).unwrap();
        // Request order is kept, not sorted.
        assert_eq!(table.get(REQUEST_KEY).unwrap(), Some(install));
        table.delete(REQUEST_KEY).unwrap();

        let mut update = module_attempt("op-update");
        update.managed_secrets = managed_secrets;
        update.managed_config_digest = managed_config_digest;
        table.upsert(&update).unwrap();
        assert_eq!(table.get("op-update").unwrap(), Some(update));
        table.delete("op-update").unwrap();
    }
}

#[test]
fn managed_secrets_and_config_digests_are_refused_for_removals_and_onboardings() {
    let test_db = TestDb::new();
    let table = test_db.table();
    for action in [Action::Remove, Action::Onboard] {
        let mut attempt = module_attempt("op-secrets");
        attempt.action = action;
        table.upsert(&attempt).unwrap();
        let before = snapshot(&test_db, "op-secrets");

        let mut with_secrets = attempt.clone();
        with_secrets.managed_secrets = vec![ManagedSecretRecord {
            name: "a.key".to_string(),
            size: 1,
        }];
        let error = table.upsert(&with_secrets).unwrap_err().to_string();
        assert!(error.contains("op-secrets"), "{error}");
        assert!(error.contains("managed secrets"), "{error}");
        assert_eq!(snapshot(&test_db, "op-secrets"), before);

        let mut with_digest = attempt;
        with_digest.managed_config_digest = Some("sha256:abcd".to_string());
        let error = table.upsert(&with_digest).unwrap_err().to_string();
        assert!(error.contains("op-secrets"), "{error}");
        assert!(error.contains("managed-config digest"), "{error}");
        assert_eq!(snapshot(&test_db, "op-secrets"), before);
        table.delete("op-secrets").unwrap();
    }
}

#[test]
fn an_install_carrying_no_managed_config_round_trips_empty() {
    let test_db = TestDb::new();
    let table = test_db.table();
    let install = install_attempt(REQUEST_KEY, HOST, TARGET, Some(7));
    assert_eq!(install.managed_secrets, Vec::new());
    assert_eq!(install.managed_config_digest, None);
    assert_eq!(install.apply_result, None);
    table.create_or_resolve(&install).unwrap();
    let stored = table.get(REQUEST_KEY).unwrap().unwrap();
    assert_eq!(stored, install);
    assert_eq!(stored.managed_secrets, Vec::new());
    assert_eq!(stored.managed_config_digest, None);
    assert_eq!(stored.apply_result, None);
}
