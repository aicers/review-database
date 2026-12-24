//! Tests of bringing the devices to the applied pack, and of the preview of
//! doing so.

use super::{
    super::super::recompute::set_before_progress_hook,
    override_tests::{linux_names, named, none, ssdp_at, with_linux_names, without_ubuntu},
    *,
};
use crate::{
    ClassificationPackError, ClassificationPackPreview, DaiDeviceError, DaiOperatorClassification,
    DaiRecomputeState,
};

/// The time the steps of these tests run at.
const THEN: i64 = NOW + HOUR;
const NO_DEVICE: [Uuid; 0] = [];
const NO_CUSTOMER: [u32; 0] = [];

fn v(version: &str) -> PackVersion {
    version.parse().unwrap()
}

/// Makes the vendor of the MACs of [`acme`] another one.
fn revendor(pack: &mut ClassificationPack) {
    pack.oui[0].vendor = "Globex".to_string();
}

/// Applies a version that is staged or kept.
fn apply_stored(store: &Store, version: &str) {
    store
        .apply_classification_pack(v(version), jiff::Timestamp::UNIX_EPOCH)
        .unwrap();
}

fn stage_pack(store: &Store, version: &str, edit: impl FnOnce(&mut ClassificationPack)) {
    let mut pack = test_pack();
    pack.manifest.version = v(version);
    edit(&mut pack);
    store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"",
            archive_sha256: [0; 32],
            origin: ClassificationPackOrigin::Bundled,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
}

/// Turns device identification of [`CUSTOMER`] on or off in `store`.
fn switch(store: &Store, on: bool) {
    switch_of(store, CUSTOMER, on);
}

fn switch_of(store: &Store, customer: u32, on: bool) {
    let stored = store.dai_settings(customer).unwrap();
    let update = DaiSettingsUpdate {
        device_account_identification: on,
        observation_kinds: stored.enabled_observation_kinds(),
        inactivity_multiplier: stored.inactivity_multiplier,
        no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
        evidence_aging_secs: stored.evidence_aging_secs,
        kerberos_preauth_realms: stored.kerberos_preauth_realms,
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    store
        .set_dai_settings(customer, stored.revision, &update)
        .unwrap();
}

/// Closes the store of `f` and opens it again.
fn reopened(f: Fixture) -> Fixture {
    let Fixture {
        store,
        _permit: permit,
        dirs,
    } = f;
    drop(Rc::into_inner(store).expect("no hook holds the store"));
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    Fixture {
        store: Rc::new(store),
        _permit: permit,
        dirs,
    }
}

impl Fixture {
    fn step(&self) -> bool {
        self.store.recompute_dai_customer(CUSTOMER, THEN).unwrap()
    }

    /// Repeats the step until [`CUSTOMER`] is finished, and returns how many
    /// it took.
    pub(super) fn finish_recompute(&self) -> usize {
        let steps = (1..=50).find(|_| self.step()).expect("the steps end");
        assert_eq!(self.store.dai_recompute_customers().unwrap(), NO_CUSTOMER);
        steps
    }

    /// Returns the target and the numbers of customers, of all and of the
    /// finished ones.
    fn progress(&self) -> (PackVersion, usize, usize) {
        let state = self.store.dai_recompute_state().unwrap().unwrap();
        (state.target, state.customers, state.finished_customers)
    }

    /// Returns the devices of [`CUSTOMER`] whose classification is of
    /// another version than `version`.
    fn behind(&self, version: &str) -> Vec<Uuid> {
        let of = |device: &Uuid| self.stored(*device).and_then(|stored| stored.pack_version);
        let devices = self.devices().into_keys();
        devices.filter(|d| of(d) != Some(v(version))).collect()
    }

    /// Returns the (from, to) of each entry a recompute wrote, by device.
    fn recomputed(&self) -> Vec<(Uuid, Option<PackVersion>, PackVersion)> {
        self.devices()
            .into_keys()
            .flat_map(|device| {
                let entries = self.changes(device).into_iter();
                entries.filter_map(move |(_, entry)| match entry.source {
                    ChangeSource::RuleRecompute { from, to } => {
                        assert_eq!(entry.kind, ChangeKind::Changed);
                        Some((device, from, to))
                    }
                    _ => None,
                })
            })
            .collect()
    }

    /// Imports `count` devices, of one MAC each.
    fn import_many(&self, count: u8) -> Vec<Uuid> {
        let rows: Vec<_> = (0..count)
            .map(|n| row(&format!("asset {n}"), &[acme(n)]))
            .collect();
        self.import_rows(&rows)
    }
}

// ---- The steps ----

#[test]
fn an_apply_and_a_rollback_bring_every_device_to_their_version() {
    let f = setup();
    let s = &f.store;
    s.ensure_default_site(CUSTOMER).unwrap();
    observe(s, &ack(m(0), acme(1)), m(0), 10);
    let observed = f.holder(acme(1));
    let [never, plain] = f.import_rows(&[row("never", &[]), row("plain", &[[2; 6]])])[..] else {
        panic!("two devices");
    };
    assert_eq!(f.stored(never), None);
    // Before the first apply there is nothing to do.
    assert_eq!(s.dai_recompute_state().unwrap(), None);
    assert_eq!(s.dai_recompute_customers().unwrap(), NO_CUSTOMER);
    let before = f.everything();
    assert!(f.step());
    assert_eq!(f.everything(), before);

    stage_pack(s, "20261218.1", |_| {});
    let applied_at = jiff::Timestamp::from_second(77).unwrap();
    s.apply_classification_pack(v("20261218.1"), applied_at)
        .unwrap();
    assert_eq!(
        s.dai_recompute_state().unwrap(),
        Some(DaiRecomputeState {
            target: v("20261218.1"),
            started_at: applied_at,
            customers: 1,
            finished_customers: 0,
        })
    );
    assert_eq!(s.dai_recompute_customers().unwrap(), [CUSTOMER]);
    assert_eq!(f.behind("20261218.1").len(), 3);
    let versions = f.devices();
    assert_eq!(f.finish_recompute(), 1);
    assert_eq!(f.progress(), (v("20261218.1"), 1, 1));
    assert_eq!(f.behind("20261218.1"), NO_DEVICE);
    assert_eq!(f.values(observed), "- - - - Acme:low");
    assert_eq!(f.values(never), EMPTY);
    let first = (observed, None, v("20261218.1"));
    assert_eq!(f.recomputed(), [first]);
    let (version, entry) = f.changes(observed).pop().unwrap();
    assert_eq!(version, versions[&observed].version + 1);
    assert_eq!(entry.time, THEN);
    for device in [never, plain] {
        assert_eq!(f.device(device), versions[&device]);
        assert_eq!(f.computed_at(device), THEN);
    }

    // Again, nothing changes, also from the start.
    let done = f.everything();
    assert!(f.step());
    assert_eq!(f.everything(), done);

    // Another version, and back.
    apply_pack(s, "20261219.1", revendor);
    assert_eq!(f.progress(), (v("20261219.1"), 1, 0));
    assert_eq!(f.values(observed), "- - - - Acme:low");
    f.finish_recompute();
    assert_eq!(f.values(observed), "- - - - Globex:low");
    apply_stored(s, "20261218.1");
    assert_eq!(f.progress(), (v("20261218.1"), 1, 0));
    f.finish_recompute();
    assert_eq!(f.values(observed), "- - - - Acme:low");
    assert_eq!(f.behind("20261218.1"), NO_DEVICE);
    assert_eq!(
        f.recomputed(),
        [
            first,
            (observed, Some(v("20261218.1")), v("20261219.1")),
            (observed, Some(v("20261219.1")), v("20261218.1")),
        ]
    );
    assert_eq!(
        f.history(observed)[0].source,
        DaiChangeSource::RuleRecompute {
            from: Some(v("20261219.1")),
            to: v("20261218.1"),
        }
    );
}

#[test]
fn a_device_computed_before_its_turn_is_skipped() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    observe(&f.store, &ack_at(m(0), "10.0.0.2", acme(2)), m(0), 10);
    let (seen, other) = (f.holder(acme(1)), f.holder(acme(2)));
    apply_pack(&f.store, "20261219.1", revendor);
    observe(&f.store, &fingerprint(acme(1)), m(1), 11);
    assert_eq!(f.values(seen), "- linux:low - - Globex:low");
    let (stored, changes) = (f.stored(seen), f.changes(seen));
    assert_eq!(
        changes.last().unwrap().1.source,
        ChangeSource::Observation(2)
    );
    f.finish_recompute();
    assert_eq!(f.stored(seen), stored);
    assert_eq!(f.changes(seen), changes);
    let versions = (Some(v("20261218.1")), v("20261219.1"));
    assert_eq!(f.recomputed(), [(other, versions.0, versions.1)]);
}

#[test]
fn a_recompute_keeps_what_an_operator_set() {
    let f = linux_names();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    let set = DaiOperatorClassification {
        vendor: Some("Acme".to_string()),
        ..named("Ubuntu")
    };
    f.set(device, &set).unwrap();
    let row = f.device(device);
    apply_pack(&f.store, "20261219.1", |pack| {
        with_linux_names(pack);
        without_ubuntu(pack);
        revendor(pack);
    });
    f.finish_recompute();
    // Computed with the new version, the result is the same.
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    assert_eq!(f.values(device), "- linux:set Ubuntu:set - Acme:set");
    assert_eq!(f.device(device), row);
    assert_eq!(f.recomputed(), []);
}

#[test]
fn steps_take_100_devices_and_go_on_in_a_reopened_store() {
    /// Returns the classification of each device, without its time, and
    /// the number of its changes, by MAC.
    fn results(f: &Fixture) -> Vec<(DaiDeviceClassification, usize)> {
        (0..205)
            .map(|n| {
                let device = f.holder(acme(n));
                let mut stored = f.stored(device).unwrap();
                stored.computed_at = None;
                (stored, f.changes(device).len())
            })
            .collect()
    }
    let mut finished = Vec::new();
    for interrupted in [false, true] {
        let mut f = classified();
        f.import_many(205);
        apply_pack(&f.store, "20261219.1", revendor);
        for left in [105, 5] {
            assert!(!f.step());
            let behind = f.behind("20261219.1");
            assert_eq!(behind.len(), left);
            // The devices are taken in the order of their ids.
            let devices: Vec<Uuid> = f.devices().into_keys().collect();
            assert_eq!(behind, devices[devices.len() - left..]);
            if interrupted {
                f = reopened(f);
                assert_eq!(f.progress(), (v("20261219.1"), 1, 0));
            }
        }
        assert!(f.step());
        assert_eq!(f.behind("20261219.1"), NO_DEVICE);
        assert_eq!(f.recomputed().len(), 205);
        finished.push(results(&f));
    }
    assert_eq!(finished[0], finished[1]);
}

#[test]
fn a_step_of_exactly_100_devices_finishes() {
    let f = classified();
    f.import_many(100);
    apply_pack(&f.store, "20261219.1", revendor);
    assert_eq!(f.finish_recompute(), 1);
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
}

#[test]
fn a_step_cut_short_by_a_failure_is_gone_over_again() {
    let f = classified();
    let devices: Vec<Uuid> = {
        f.import_many(5);
        f.devices().into_keys().collect()
    };
    apply_pack(&f.store, "20261219.1", revendor);
    // The classification of the third cannot be read.
    let key = device_key(CUSTOMER, devices[2]);
    let stored = f.stored(devices[2]).unwrap();
    let cf = f.db().cf_handle(FAMILY).unwrap();
    f.db().put_cf(cf, &key, b"\xff").unwrap();
    f.store.recompute_dai_customer(CUSTOMER, THEN).unwrap_err();
    assert_eq!(f.progress(), (v("20261219.1"), 1, 0));
    let row = ClassificationRow {
        result: stored,
        ..ClassificationRow::default()
    };
    f.put(FAMILY, &key, &row);
    assert_eq!(f.behind("20261219.1"), devices[2..]);
    f.finish_recompute();
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    assert_eq!(f.recomputed().len(), 5);
}

// ---- A change of the target, or of the customer, in the middle ----

#[test]
fn another_apply_starts_the_customer_over() {
    // Between two steps.
    let f = classified();
    f.import_many(105);
    apply_pack(&f.store, "20261219.1", revendor);
    assert!(!f.step());
    apply_pack(&f.store, "20261220.1", |_| {});
    assert_eq!(f.progress(), (v("20261220.1"), 1, 0));
    assert_eq!(f.finish_recompute(), 2);
    assert_eq!(f.behind("20261220.1"), NO_DEVICE);
    // 100 devices there and back; the others only ever saw Acme.
    assert_eq!(f.recomputed().len(), 200);

    drop(f);
    // During a step, which stops at the next device.
    let f = classified();
    f.import_many(5);
    apply_pack(&f.store, "20261219.1", revendor);
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        apply_pack(&store, "20261220.1", |_| {});
    }));
    assert!(!f.step());
    assert_eq!(f.behind("20261218.1"), NO_DEVICE);
    assert_eq!(f.progress(), (v("20261220.1"), 1, 0));
    f.finish_recompute();
    assert_eq!(f.behind("20261220.1"), NO_DEVICE);
    assert_eq!(f.recomputed(), []);
}

#[test]
fn a_step_stores_no_progress_over_a_clearing() {
    // An apply before the step stores its progress, then a rollback to the
    // version the step worked for, with a device computed in between.
    let f = classified();
    let devices = f.import_many(5);
    apply_pack(&f.store, "20261219.1", revendor);
    let store = Rc::clone(&f.store);
    let first = devices[0];
    let version = f.device(first).version;
    set_before_progress_hook(Box::new(move |_| {
        apply_pack(&store, "20261220.1", |_| {});
        store
            .set_dai_device_classification(
                CUSTOMER,
                first,
                version + 1,
                &DaiOperatorClassification {
                    device_type: Some(DaiDeviceType::Iot),
                    ..none()
                },
            )
            .unwrap();
        apply_stored(&store, "20261219.1");
    }));
    assert!(!f.step());
    assert_eq!(f.behind("20261219.1"), [first]);
    assert_eq!(f.progress(), (v("20261219.1"), 1, 0));
    f.finish_recompute();
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    assert_eq!(f.values(first), "iot:set - - - Globex:low");

    // The customer turned off and on.
    apply_pack(&f.store, "20261221.1", |_| {});
    let store = Rc::clone(&f.store);
    set_before_progress_hook(Box::new(move |_| {
        switch(&store, false);
        switch(&store, true);
    }));
    assert!(!f.step());
    assert_eq!(f.progress(), (v("20261221.1"), 1, 0));
    assert_eq!(f.finish_recompute(), 1);

    // A step of the same customer that came further.
    apply_pack(&f.store, "20261222.1", |_| {});
    let store = Rc::clone(&f.store);
    set_before_progress_hook(Box::new(move |_| {
        assert!(store.recompute_dai_customer(CUSTOMER, THEN).unwrap());
    }));
    assert!(f.step());
    assert_eq!(f.progress(), (v("20261222.1"), 1, 1));
}

#[test]
fn a_customer_is_recomputed_once_it_is_on() {
    let f = classified();
    let devices = f.import_many(5);
    switch(&f.store, false);
    apply_pack(&f.store, "20261219.1", revendor);
    assert_eq!(f.progress(), (v("20261219.1"), 0, 0));
    assert_eq!(f.store.dai_recompute_customers().unwrap(), NO_CUSTOMER);
    let before = f.everything();
    assert!(f.step());
    assert_eq!(f.everything(), before);
    switch(&f.store, true);
    assert_eq!(f.store.dai_recompute_customers().unwrap(), [CUSTOMER]);
    f.finish_recompute();
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    assert_eq!(f.recomputed().len(), 5);

    // Finished, off during an apply, and on again.
    switch(&f.store, false);
    apply_pack(&f.store, "20261220.1", |_| {});
    switch(&f.store, true);
    assert_eq!(f.progress(), (v("20261220.1"), 1, 0));
    f.finish_recompute();
    assert_eq!(f.behind("20261220.1"), NO_DEVICE);

    // Off during a step, which stops, and on after it.
    apply_pack(&f.store, "20261221.1", revendor);
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| switch(&store, false)));
    assert!(f.step());
    assert_eq!(f.behind("20261221.1").len(), devices.len());
    assert_eq!(f.progress(), (v("20261221.1"), 0, 0));
    switch(&f.store, true);
    // Off and on during a step.
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        switch(&store, false);
        switch(&store, true);
    }));
    assert!(!f.step());
    assert_eq!(f.behind("20261221.1").len(), devices.len());
    f.finish_recompute();
    assert_eq!(f.behind("20261221.1"), NO_DEVICE);
}

#[test]
fn each_customer_has_its_own_progress() {
    let f = classified();
    f.import_many(5);
    let rows = [row("theirs", &[acme(1)])];
    f.store.import_dai_devices(OTHER, &rows).unwrap();
    switch_of(&f.store, OTHER, true);
    apply_pack(&f.store, "20261219.1", revendor);
    let left = || f.store.dai_recompute_customers().unwrap();
    assert_eq!(left(), [CUSTOMER, OTHER]);
    assert!(f.step());
    assert_eq!(left(), [OTHER]);
    assert_eq!(f.progress(), (v("20261219.1"), 2, 1));
    let theirs = f.rows_of(FAMILY, OTHER);
    assert!(f.store.recompute_dai_customer(OTHER, THEN).unwrap());
    assert_ne!(f.rows_of(FAMILY, OTHER), theirs);
    assert_eq!(f.progress(), (v("20261219.1"), 2, 2));

    // Turning one on again leaves the progress of the other, also while a
    // step of that one runs.
    switch_of(&f.store, OTHER, false);
    switch_of(&f.store, OTHER, true);
    assert_eq!(left(), [OTHER]);
    apply_pack(&f.store, "20261220.1", |_| {});
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        switch_of(&store, OTHER, false);
        switch_of(&store, OTHER, true);
    }));
    while !f.step() {}
    assert_eq!(left(), [OTHER]);
    assert_eq!(f.behind("20261220.1"), NO_DEVICE);
}

#[test]
fn no_customer_is_listed_in_a_new_store() {
    let _permit = acquire_db_permit();
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    assert_eq!(store.dai_identification_customers().unwrap(), NO_CUSTOMER);
}

#[test]
fn the_customers_with_identification_on_are_listed_with_or_without_a_pack() {
    // Customers with no node, whose ids sort otherwise as little-endian
    // bytes or as text.
    const NODELESS: [u32; 3] = [256, 10, 3];
    let f = setup();
    let s = &f.store;
    let listed = || s.dai_identification_customers().unwrap();
    let counted = || {
        s.dai_recompute_state()
            .unwrap()
            .map(|state| state.customers)
    };
    assert_eq!(listed(), [CUSTOMER]);
    for customer in NODELESS {
        switch_of(s, customer, true);
    }
    // One with settings stored that were never on.
    switch_of(s, OTHER, false);
    assert_eq!(listed(), [CUSTOMER, 3, 10, 256]);
    switch_of(s, 10, false);
    assert_eq!(listed(), [CUSTOMER, 3, 256]);

    // Neither staging nor applying a pack changes the list.
    stage_pack(s, "20261218.1", |_| {});
    assert_eq!(listed(), [CUSTOMER, 3, 256]);
    assert_eq!(counted(), None);
    assert_eq!(s.dai_recompute_customers().unwrap(), NO_CUSTOMER);
    apply_stored(s, "20261218.1");
    assert_eq!(listed(), [CUSTOMER, 3, 256]);
    assert_eq!(counted(), Some(3));
    assert_eq!(s.dai_recompute_customers().unwrap(), listed());

    // A finished customer stays listed.
    assert!(f.step());
    assert_eq!(s.dai_recompute_customers().unwrap(), [3, 256]);
    assert_eq!(listed(), [CUSTOMER, 3, 256]);

    switch_of(s, 10, true);
    switch_of(s, 3, false);
    assert_eq!(listed(), [CUSTOMER, 10, 256]);
    assert_eq!(counted(), Some(3));
    s.delete_dai_customer(256, &[]).unwrap();
    assert_eq!(listed(), [CUSTOMER, 10]);
    assert_eq!(counted(), Some(2));

    // After another apply and a rollback.
    stage_pack(s, "20261219.1", revendor);
    for version in ["20261219.1", "20261218.1"] {
        apply_stored(s, version);
        assert_eq!(listed(), [CUSTOMER, 10]);
        assert_eq!(counted(), Some(2));
    }

    for customer in [CUSTOMER, 10] {
        s.delete_dai_customer(customer, &[]).unwrap();
    }
    assert_eq!(listed(), NO_CUSTOMER);
    assert_eq!(counted(), Some(0));
}

#[test]
fn a_device_merged_away_before_its_turn_gets_no_row() {
    let f = classified();
    f.import_many(3);
    // The devices keep no asset id, so that they can be merged.
    let mut rows: BTreeMap<Uuid, DeviceRow> = f.devices();
    for (device, row) in &mut rows {
        row.operator_asset_id = None;
        f.put(
            super::super::super::super::DAI_DEVICES,
            &device_key(CUSTOMER, *device),
            row,
        );
    }
    let devices: Vec<Uuid> = rows.into_keys().collect();
    let (survivor, last) = (devices[0], devices[2]);
    apply_pack(&f.store, "20261219.1", revendor);
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        store
            .merge_dai_devices(
                CUSTOMER,
                survivor,
                &[last],
                &crate::DaiDeviceContextEdit::default(),
            )
            .unwrap();
    }));
    assert!(f.step());
    assert_eq!(f.stored(last), None);
    assert_eq!(f.count(FAMILY), 2);
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    // The merge computed the survivor.
    let recomputed: Vec<Uuid> = f.recomputed().into_iter().map(|r| r.0).collect();
    assert_eq!(recomputed, [devices[1]]);
}

#[test]
fn a_customer_deletion_removes_its_progress() {
    let recompute = super::super::super::super::DAI_CLASSIFICATION_RECOMPUTE;
    let f = classified();
    let empty = f.rows(recompute);
    f.import_many(2);
    f.finish_recompute();
    assert_ne!(f.rows(recompute), empty);
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.rows(recompute), empty);
    assert_eq!(f.progress(), (v("20261218.1"), 0, 0));
    let before = f.everything();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(f.everything(), before);

    drop(f);
    // During a step, right after its devices.
    let f = classified();
    f.import_many(2);
    let store = Rc::clone(&f.store);
    set_before_progress_hook(Box::new(move |_| {
        store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    }));
    assert!(f.step());
    assert_eq!(f.rows(recompute), empty);
    drop(f);
    // And while it computes one.
    let f = classified();
    f.import_many(2);
    apply_pack(&f.store, "20261219.1", revendor);
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    }));
    assert!(f.step());
    assert_eq!(f.count(FAMILY), 0);
    assert_eq!(f.count(super::super::super::super::DAI_DEVICE_CHANGES), 0);
}

// ---- Concurrency ----

#[test]
fn a_recompute_racing_an_observation_rests_on_its_input() {
    // Also where the recompute alone would leave the same result.
    let edits: [fn(&mut ClassificationPack); 2] = [revendor, |_| {}];
    for edit in edits {
        for observation_first in [false, true] {
            let f = classified();
            observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
            let device = f.holder(acme(1));
            apply_pack(&f.store, "20261219.1", edit);
            let store = Rc::clone(&f.store);
            if observation_first {
                set_before_operation_commit_hook(Box::new(move |_| {
                    observe(&store, &software(ADDR, UBUNTU), m(1), 11);
                }));
                assert!(f.step());
                assert_eq!(f.recomputed(), []);
            } else {
                set_before_apply_commit_hook(Box::new(move |_| {
                    assert!(store.recompute_dai_customer(CUSTOMER, THEN).unwrap());
                }));
                observe(&f.store, &software(ADDR, UBUNTU), m(1), 11);
            }
            let values = f.values(device);
            assert!(
                values.starts_with("- linux:high Ubuntu:high - "),
                "{values}"
            );
            assert_eq!(f.computed_at(device), 11);
            assert_eq!(f.behind("20261219.1"), NO_DEVICE);
            f.assert_current(device);
        }
    }
}

#[test]
fn a_recompute_racing_an_override_keeps_it() {
    let set = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Server),
        ..none()
    };
    // The write first: the device is computed by it, then skipped.
    let f = classified();
    let device = f.import_rows(&[row("asset", &[acme(1)])])[0];
    let version = f.device(device).version;
    apply_pack(&f.store, "20261219.1", revendor);
    let (store, given) = (Rc::clone(&f.store), set.clone());
    set_before_operation_commit_hook(Box::new(move |_| {
        store
            .set_dai_device_classification(CUSTOMER, device, version, &given)
            .unwrap();
    }));
    assert!(f.step());
    assert_eq!(f.values(device), "server:set - - - Globex:low");
    assert_eq!(f.device(device).version, version + 1);
    assert_eq!(f.recomputed(), []);

    drop(f);
    // The recompute first: it raised the version the write expects.
    let f = classified();
    let device = f.import_rows(&[row("asset", &[acme(1)])])[0];
    let version = f.device(device).version;
    apply_pack(&f.store, "20261219.1", revendor);
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        assert!(store.recompute_dai_customer(CUSTOMER, THEN).unwrap());
    }));
    let error = f.set_at(device, &set, NOW).unwrap_err();
    assert_eq!(
        error.downcast_ref(),
        Some(&DaiDeviceError::StaleDeviceVersion {
            stored: version + 1
        })
    );
    assert_eq!(f.values(device), "- - - - Globex:low");
}

// ---- The preview ----

#[test]
fn the_preview_counts_the_entries_the_recompute_writes() {
    let f = linux_names();
    let devices = f.import_many(4);
    // One whose vendor an operator set, which hides the change, one whose
    // name loses its version, and one that was never computed.
    let vendor = DaiOperatorClassification {
        vendor: Some("Acme".to_string()),
        ..none()
    };
    f.set(devices[0], &vendor).unwrap();
    observe(&f.store, &ack(m(0), globex(1)), m(0), 10);
    observe(&f.store, &ssdp_at(ADDR, "ubuntu"), m(1), 10);
    f.set(f.holder(globex(1)), &named("Ubuntu")).unwrap();
    f.finish_recompute();
    let [never] = f.import_rows(&[row("never", &[])])[..] else {
        panic!("one device");
    };
    assert_eq!(f.stored(never), None);

    stage_pack(&f.store, "20261219.1", |pack| {
        with_linux_names(pack);
        without_ubuntu(pack);
        revendor(pack);
    });
    let before = f.everything();
    let count = |version, customer| {
        f.store
            .preview_classification_pack(v(version), customer, NOW)
    };
    assert_eq!(count("20261219.1", CUSTOMER).unwrap(), 4);
    assert_eq!(count("20261219.1", OTHER).unwrap(), 0);
    assert_eq!(f.everything(), before);
    for (version, expected) in [
        (
            "20261218.1",
            ClassificationPackError::InvalidState {
                version: v("20261218.1"),
                state: crate::ClassificationPackState::Applied,
            },
        ),
        (
            "20261230.1",
            ClassificationPackError::UnknownVersion {
                version: v("20261230.1"),
            },
        ),
    ] {
        let error = count(version, CUSTOMER).unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&expected));
    }
    let preview = ClassificationPackPreview {
        changed_devices: BTreeMap::from([(CUSTOMER, 4)]),
        finished: true,
    };
    f.store
        .set_classification_pack_preview(v("20261219.1"), Some(v("20261218.1")), &preview)
        .unwrap();

    apply_stored(&f.store, "20261219.1");
    f.finish_recompute();
    assert_eq!(f.recomputed().len(), 4);
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
}

#[test]
fn the_preview_of_a_first_pack_compares_with_empty_fields() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let devices = f.import_many(3);
    // A device without a stored result compares as empty.
    let cf = f.db().cf_handle(FAMILY).unwrap();
    let key = device_key(CUSTOMER, devices[0]);
    f.db().delete_cf(cf, key).unwrap();
    f.import_rows(&[row("never", &[])]);
    stage_pack(&f.store, "20261218.1", |_| {});
    let count = f
        .store
        .preview_classification_pack(v("20261218.1"), CUSTOMER, NOW);
    assert_eq!(count.unwrap(), 3);
    apply_stored(&f.store, "20261218.1");
    f.finish_recompute();
    let recomputed = f.recomputed();
    assert_eq!(recomputed.len(), 3);
    assert!(recomputed.iter().all(|(_, from, _)| from.is_none()));
}

// ---- Backup ----

#[test]
fn a_restore_brings_back_the_override_and_the_progress() {
    let mut f = classified();
    let devices = f.import_many(105);
    f.set(devices[0], &named("Ubuntu")).unwrap();
    apply_pack(&f.store, "20261219.1", revendor);
    assert!(!f.step());
    let before = f.everything();
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();

    f.set(devices[0], &none()).unwrap();
    f.finish_recompute();
    apply_pack(&f.store, "20261220.1", |_| {});
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    let meta = |rows: &[Vec<RawRow>]| {
        // A restore draws another restore generation.
        let meta = crate::tables::MAP_NAMES
            .iter()
            .position(|name| *name == super::super::super::super::DAI_META);
        let mut rows = rows.to_vec();
        rows.remove(meta.unwrap());
        rows
    };
    assert_eq!(meta(&f.everything()), meta(&before));
    assert_eq!(f.progress(), (v("20261219.1"), 1, 0));
    assert_eq!(f.finish_recompute(), 1);
    assert_eq!(f.behind("20261219.1"), NO_DEVICE);
    assert_eq!(f.values(devices[0]), "- linux:set Ubuntu:set - Globex:low");
}

#[test]
fn role_only_pack_changes_are_counted_and_recomputed() {
    let f = classified();
    observe(&f.store, &ack(m(0), acme(1)), m(0), 10);
    let device = f.holder(acme(1));
    // A pack type candidate prevents role fallback, isolating the role change.
    observe(&f.store, &printer("", "_a._tcp"), m(1), 11);
    f.finish_recompute();
    stage_pack(&f.store, "20261219.1", |pack| {
        pack.roles = serde_json::from_value(serde_json::json!([
            {"id":"role-new","role":"iot_candidate","grade":"low","dhcp_server":false}
        ]))
        .unwrap();
    });
    let preview = f
        .store
        .preview_classification_pack(v("20261219.1"), CUSTOMER, NOW)
        .unwrap();
    assert_eq!(preview, 1);
    let version = f.device(device).version;
    apply_stored(&f.store, "20261219.1");
    f.finish_recompute();
    assert_eq!(f.device(device).version, version + 1);
    assert_eq!(f.latest_change(device).1, ["classification.roles"]);
    assert_eq!(f.recomputed().len(), 1);
    f.assert_current(device);
}
