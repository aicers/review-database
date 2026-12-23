//! Tests of the read of current device and account names by id.

use super::super::super::account::account_key;
use super::super::super::device::alias_key;
use super::super::super::netbios::AccountAliasRow;
use super::public_reads::{imported, seed};
use super::*;
use crate::{
    DAI_NAMES_BY_ID_MAX_IDS, DaiDeviceContextEdit, DaiNameById, DaiNames, DaiNamesByIdError,
};

const UNKNOWN: Uuid = Uuid::from_u128(99);

fn entry(requested: Uuid, current: Uuid, name: Option<&str>) -> DaiNameById {
    DaiNameById {
        requested,
        current: Some(current),
        name: name.map(str::to_string),
    }
}

/// Returns the entry of an id that names nothing.
fn nothing(requested: Uuid) -> DaiNameById {
    DaiNameById {
        requested,
        current: None,
        name: None,
    }
}

fn account_alias(f: &Fixture, old: Uuid, current: Uuid) {
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &account_key(CUSTOMER, old),
        &AccountAliasRow {
            current,
            changed: NOON,
        },
    );
}

fn names(f: &Fixture, devices: &[Uuid], accounts: &[Uuid]) -> DaiNames {
    f.store
        .dai_names_by_id(CUSTOMER, devices, accounts)
        .unwrap()
}

/// Returns a fixture with a device `host`, one without a name that two
/// others were merged into one after the other, and their ids: the named
/// one, the first and the second merged away, and the current one.
fn devices() -> (Fixture, [Uuid; 4]) {
    let f = setup();
    for (n, addr) in [(2, "10.0.0.2"), (3, "10.0.0.3"), (4, "10.0.0.4")] {
        f.applied(A, &Lease::ack(NOON, addr, n));
    }
    f.applied(
        A,
        &Lease {
            hostname: Some("host"),
            ..Lease::ack(NOON, "10.0.0.1", 1)
        },
    );
    let ids = [1, 2, 3, 4].map(|n| f.owner(n));
    for (survivor, other) in [(ids[2], ids[1]), (ids[3], ids[2])] {
        f.store
            .merge_dai_devices(
                CUSTOMER,
                survivor,
                &[other],
                &DaiDeviceContextEdit::default(),
            )
            .unwrap();
    }
    (f, ids)
}

#[test]
fn each_id_has_its_current_id_and_name_in_the_order_given() {
    let (f, [named, oldest, older, unnamed]) = devices();
    let alice = seed(&f, "alice@realm");
    let (old, first) = (Uuid::from_u128(7), Uuid::from_u128(8));
    account_alias(&f, first, old);
    account_alias(&f, old, alice);
    // An alias whose account or device is gone names nothing.
    let dangling = Uuid::from_u128(9);
    account_alias(&f, dangling, UNKNOWN);
    f.put(
        super::super::super::super::DAI_DEVICE_ALIASES,
        &alias_key(CUSTOMER, dangling),
        &AliasRow {
            current: UNKNOWN,
            time: NOON,
            reason: AliasReason::Merged,
        },
    );
    let expected_devices = [
        entry(older, unnamed, None),
        entry(named, named, Some("host")),
        nothing(UNKNOWN),
        entry(oldest, unnamed, None),
        entry(named, named, Some("host")),
        nothing(dangling),
        entry(unnamed, unnamed, None),
        // An account id is no device id.
        nothing(alice),
    ];
    let name = f.account("ALICE@REALM").1.name;
    let expected_accounts = [
        entry(first, alice, Some(&name)),
        nothing(UNKNOWN),
        entry(alice, alice, Some(&name)),
        entry(old, alice, Some(&name)),
        entry(alice, alice, Some(&name)),
        nothing(dangling),
        nothing(named),
    ];
    let devices = expected_devices.each_ref().map(|e| e.requested);
    let accounts = expected_accounts.each_ref().map(|e| e.requested);
    let both = names(&f, &devices, &accounts);
    assert_eq!(both.devices, expected_devices);
    assert_eq!(both.accounts, expected_accounts);
    // Either list, or both, may be empty.
    let only_devices = names(&f, &devices, &[]);
    assert_eq!(only_devices.devices, expected_devices);
    assert_eq!(only_devices.accounts, []);
    let only_accounts = names(&f, &[], &accounts);
    assert_eq!(only_accounts.devices, []);
    assert_eq!(only_accounts.accounts, expected_accounts);
    assert_eq!(names(&f, &[], &[]), DaiNames::default());
}

#[test]
fn a_name_is_the_one_the_device_has_now() {
    let f = setup();
    let device = imported(&f, "asset", None);
    assert_eq!(
        names(&f, &[device], &[]).devices,
        [entry(device, device, None)]
    );
    let row = crate::DaiImportRow {
        asset_id: "asset".to_string(),
        name: Some("front desk".to_string()),
        ..Default::default()
    };
    f.store.import_dai_devices(CUSTOMER, &[row]).unwrap();
    assert_eq!(
        names(&f, &[device], &[]).devices,
        [entry(device, device, Some("front desk"))]
    );
}

#[test]
fn an_id_of_another_customer_names_nothing() {
    let (f, [named, oldest, ..]) = devices();
    let alice = seed(&f, "alice@realm");
    let old = Uuid::from_u128(7);
    account_alias(&f, old, alice);
    let found = f
        .store
        .dai_names_by_id(OTHER, &[named, oldest], &[alice, old])
        .unwrap();
    assert_eq!(found.devices, [nothing(named), nothing(oldest)]);
    assert_eq!(found.accounts, [nothing(alice), nothing(old)]);
}

#[test]
fn up_to_the_limit_of_each_kind_is_answered_and_more_is_refused() {
    let (f, [named, ..]) = devices();
    let alice = seed(&f, "alice@realm");
    assert_eq!(DAI_NAMES_BY_ID_MAX_IDS, 100);
    let most = names(&f, &[named; 100], &[alice; 100]);
    assert_eq!((most.devices.len(), most.accounts.len()), (100, 100));
    assert!(most.devices.iter().all(|e| e.current == Some(named)));
    assert!(most.accounts.iter().all(|e| e.current == Some(alice)));
    let refused = |devices: &[Uuid], accounts: &[Uuid]| {
        f.store
            .dai_names_by_id(CUSTOMER, devices, accounts)
            .unwrap_err()
            .downcast::<DaiNamesByIdError>()
            .unwrap()
    };
    assert_eq!(
        refused(&[named; 101], &[]),
        DaiNamesByIdError::TooManyDevices { count: 101 }
    );
    assert_eq!(
        refused(&[named], &[alice; 101]),
        DaiNamesByIdError::TooManyAccounts { count: 101 }
    );
}
