//! Public account APIs and machine account operator marks.
use super::super::super::account::account_key;
use super::super::super::netbios::AccountAliasRow;
use super::super::super::radius::{RadiusAccountRow, device_account_key};
use super::*;
use crate::{
    DaiAccountError, DaiAccountFilter, DaiAccountKind, DaiAccountKindSource, DaiAccountsByIdError,
    DaiDeviceError, DaiImportOutcome, DaiImportRow, DaiImportRowError, DaiPageDirection,
    DaiPageRequest, DaiSearchTarget,
};

fn request<K>() -> DaiPageRequest<K> {
    DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 200,
    }
}
pub(super) fn seed(f: &Fixture, name: &str) -> Uuid {
    let dai = f.dai();
    dai.write_operation(|txn| {
        dai.create_account(
            txn,
            CUSTOMER,
            &super::super::super::account::canonical_name(
                name,
                super::super::super::account::TextSource::AccountString,
            )
            .unwrap(),
            NOON,
            NOON,
        )
    })
    .unwrap()
}
pub(super) fn imported(f: &Fixture, asset: &str, machine: Option<&str>) -> Uuid {
    let outcomes = f
        .dai()
        .import_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: asset.into(),
                machine_account: machine.map(str::to_string),
                ..Default::default()
            }],
            &NOON,
        )
        .unwrap();
    match outcomes.first().unwrap() {
        DaiImportOutcome::Created { device }
        | DaiImportOutcome::Updated { device }
        | DaiImportOutcome::Attached { device } => *device,
        other @ DaiImportOutcome::Error(_) => panic!("{other:?}"),
    }
}
#[test]
#[allow(clippy::too_many_lines)] // Exercises the read and edit contract against one fixture.
fn lists_aliases_filters_by_id_and_revision_edits() {
    let f = setup();
    let alice = seed(&f, "alice@realm");
    let bob = seed(&f, "domain\\bob");
    let machine = seed(&f, "pc$@realm");
    let old = Uuid::from_u128(7);
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &account_key(CUSTOMER, old),
        &AccountAliasRow {
            current: alice,
            changed: NOON,
        },
    );
    let devices = f.rows(super::super::super::super::DAI_DEVICES);
    let changes = f.rows(super::super::super::super::DAI_DEVICE_CHANGES);
    let all = f
        .store
        .dai_accounts(CUSTOMER, &DaiAccountFilter::default(), &request(), NOON)
        .unwrap();
    assert_eq!(all.total, 3);
    assert!(all.rows.windows(2).all(|r| r[0].account < r[1].account));
    assert_eq!(
        all.rows
            .iter()
            .find(|r| r.account == alice)
            .unwrap()
            .alias_ids,
        [old]
    );
    for needle in ["realm", "domain"] {
        assert_eq!(
            f.store
                .dai_accounts(
                    CUSTOMER,
                    &DaiAccountFilter {
                        name_part: Some(needle.into()),
                        ..Default::default()
                    },
                    &request(),
                    NOON
                )
                .unwrap()
                .total,
            0
        );
    }
    assert_eq!(
        f.store
            .dai_accounts(
                CUSTOMER,
                &DaiAccountFilter {
                    name_part: Some(" LiC ".into()),
                    ..Default::default()
                },
                &request(),
                NOON
            )
            .unwrap()
            .rows[0]
            .account,
        alice
    );
    let mut page = request();
    page.limit = 1;
    let first = f
        .store
        .dai_accounts(CUSTOMER, &DaiAccountFilter::default(), &page, NOON)
        .unwrap();
    assert!(first.has_more);
    assert_eq!(first.total, 3);
    page.from = Some(first.rows[0].account);
    let second = f
        .store
        .dai_accounts(CUSTOMER, &DaiAccountFilter::default(), &page, NOON)
        .unwrap();
    assert_ne!(first.rows, second.rows);
    let detail = f.store.dai_account(CUSTOMER, old, NOON).unwrap().unwrap();
    assert!(detail.alias_followed);
    assert_eq!(detail.account, alice);
    assert_eq!(detail.forms, ["alice@realm"]);
    assert!(
        f.store
            .dai_account(CUSTOMER, Uuid::nil(), NOON)
            .unwrap()
            .is_none()
    );
    let ids = [old, bob, old, Uuid::nil()];
    let found = f.store.dai_accounts_by_id(CUSTOMER, &ids, NOON).unwrap();
    assert_eq!(found.iter().map(|r| r.0).collect::<Vec<_>>(), ids);
    assert_eq!(found[0].1, found[2].1);
    assert!(found[3].1.is_none());
    assert_eq!(
        f.store
            .dai_accounts_by_id(CUSTOMER, &vec![old; 1000], NOON)
            .unwrap()
            .len(),
        1000
    );
    assert_eq!(
        f.store
            .dai_accounts_by_id(CUSTOMER, &vec![old; 1001], NOON)
            .unwrap_err()
            .downcast::<DaiAccountsByIdError>()
            .unwrap(),
        DaiAccountsByIdError::TooManyIds { count: 1001 }
    );
    let updated = f
        .store
        .update_dai_account(
            CUSTOMER,
            old,
            0,
            None,
            Some(DaiOperatorPrivilege::Privileged),
        )
        .unwrap();
    assert_eq!(updated.revision, 1);
    assert_eq!(updated.kind_source, DaiAccountKindSource::Name);
    assert_eq!(
        f.store
            .update_dai_account(
                CUSTOMER,
                alice,
                0,
                None,
                Some(DaiOperatorPrivilege::NotPrivileged)
            )
            .unwrap_err()
            .downcast::<DaiAccountError>()
            .unwrap(),
        DaiAccountError::StaleRevision { stored: 1 }
    );
    let updated = f
        .store
        .update_dai_account(CUSTOMER, alice, 1, Some(DaiAccountKind::User), None)
        .unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.kind_source, DaiAccountKindSource::Operator);
    let before = f.rows(super::super::super::super::DAI_ACCOUNTS);
    assert_eq!(
        f.store
            .update_dai_account(
                CUSTOMER,
                alice,
                2,
                Some(DaiAccountKind::User),
                Some(DaiOperatorPrivilege::Privileged)
            )
            .unwrap(),
        updated
    );
    assert_eq!(before, f.rows(super::super::super::super::DAI_ACCOUNTS));
    assert_eq!(
        f.store
            .update_dai_account(CUSTOMER, alice, 2, Some(DaiAccountKind::Service), None)
            .unwrap()
            .revision,
        3
    );
    assert!(
        f.store
            .update_dai_account(CUSTOMER, bob, 0, Some(DaiAccountKind::Machine), None)
            .is_err()
    );
    assert!(
        f.store
            .update_dai_account(CUSTOMER, machine, 0, Some(DaiAccountKind::User), None)
            .is_err()
    );
    assert!(
        f.store
            .update_dai_account(
                CUSTOMER,
                machine,
                0,
                None,
                Some(DaiOperatorPrivilege::Privileged)
            )
            .unwrap()
            .privileged
    );
    let filtered = f
        .store
        .dai_accounts(
            CUSTOMER,
            &DaiAccountFilter {
                kinds: Some(vec![DaiAccountKind::Service]),
                privileged: Some(true),
                ..Default::default()
            },
            &request(),
            NOON,
        )
        .unwrap();
    assert_eq!(filtered.rows.len(), 1);
    assert_eq!(filtered.rows[0].account, alice);
    assert_eq!(devices, f.rows(super::super::super::super::DAI_DEVICES));
    assert_eq!(
        changes,
        f.rows(super::super::super::super::DAI_DEVICE_CHANGES)
    );
}
#[test]
fn detail_history_and_logon_windows_and_pages() {
    let f = setup();
    let account = seed(&f, "alice");
    let device = Uuid::from_u128(99);
    for start in 0..60 {
        let row = RadiusAccountRow {
            end: if start == 58 { Some(90) } else { None },
            account,
            end_estimated: false,
            session: Vec::new(),
            last: start,
            inactivity: 100,
            device: Some(device),
            mac: None,
            endpoint: None,
            nas_id: "nas".into(),
            nas_port: 42,
            nas_port_id: "port".into(),
        };
        f.put(
            super::super::super::super::DAI_ACCOUNT_BINDINGS,
            &KeyWriter::default()
                .u32(CUSTOMER)
                .str("site")
                .ip(ip("10.0.0.1"))
                .i64(start)
                .finish(),
            &row,
        );
        f.put(
            super::super::super::super::DAI_DEVICE_ACCOUNTS,
            &device_account_key(CUSTOMER, device, start, account),
            &row,
        );
    }
    let detail = f
        .store
        .dai_account(CUSTOMER, account, 158)
        .unwrap()
        .unwrap();
    assert_eq!(detail.bindings.len(), 50);
    assert_eq!(detail.device_sessions.len(), 50);
    assert_eq!(detail.bindings[0].start, 59);
    assert_eq!(detail.bindings[0].end, None);
    assert_eq!(detail.bindings[1].end, Some(90));
    assert!(!detail.bindings[1].end_estimated);
    assert_eq!(detail.bindings[2].end, Some(157));
    assert!(detail.bindings[2].end_estimated);
    assert_eq!(detail.device_sessions[0].nas_port, 42);
    assert_eq!(detail.device_sessions.last().unwrap().start, 10);
    let today = date_of(NOON).unwrap();
    for day in 0..32 {
        for source in 0..5 {
            f.put(
                super::super::super::super::DAI_LOGONS,
                &logon_key(
                    CUSTOMER,
                    &LogonKey {
                        account,
                        date: today - day,
                        source: format!("source{source}"),
                        target: "target".into(),
                        protocol: 0,
                    },
                ),
                &counts(1, 2, 3, NOON, NOON),
            );
        }
    }
    let mut page = request();
    let first = f
        .store
        .dai_account_logons(CUSTOMER, account, &page, NOON)
        .unwrap()
        .unwrap();
    assert_eq!(first.total, 150);
    assert_eq!(first.rows.len(), 100);
    assert!(first.has_more);
    page.from = first.rows.last().map(|r| r.key.clone());
    let second = f
        .store
        .dai_account_logons(CUSTOMER, account, &page, NOON)
        .unwrap()
        .unwrap();
    assert_eq!(second.rows.len(), 50);
    assert!(!second.has_more);
    assert!(first.rows.last().unwrap().key < second.rows[0].key);
    assert_eq!(second.rows.last().unwrap().key.date, today - 29);
}
#[test]
fn machine_marks_link_matching_bare_user_accounts() {
    for import in [false, true] {
        let f = setup();
        let account = seed(&f, "CN=HOST$@REALM");
        let before = f.accounts();
        let (_, row) = before.get("CN=HOST$@REALM").unwrap();
        assert_eq!(row.kind, AccountKind::User);
        assert!(!row.realm_form);
        assert_eq!(row.machine_device, None);

        let device = imported(&f, "asset", None);
        let version = f.device(device).version;
        if import {
            assert_eq!(imported(&f, "asset", Some(" cn=host$@realm ")), device);
        } else {
            f.store
                .set_dai_device_machine_account(CUSTOMER, device, version, " cn=host$@realm ")
                .unwrap();
        }
        let detail = f
            .store
            .dai_account(CUSTOMER, account, NOON)
            .unwrap()
            .unwrap();
        assert_eq!(detail.row.machine_device, Some(device));
        assert_eq!(detail.row.kind, DaiAccountKind::User);
        assert_eq!(detail.row.revision, row.revision);
        assert_eq!(f.accounts().len(), before.len());
        let device_detail = f.store.dai_device(CUSTOMER, device, NOON).unwrap().unwrap();
        assert_eq!(device_detail.version, version + 1);
        assert!(device_detail.identifiers.iter().any(|id| {
            id.identifier.kind == crate::DaiIdentifierKind::MachineAccount
                && id.identifier.value == "CN=HOST$@REALM"
                && id.account == Some(account)
        }));

        f.store
            .remove_dai_device_machine_account(CUSTOMER, device, version + 1)
            .unwrap();
        assert_eq!(
            f.store
                .dai_account(CUSTOMER, account, NOON)
                .unwrap()
                .unwrap()
                .row
                .machine_device,
            None
        );
    }
}
#[test]
#[allow(clippy::too_many_lines)] // Follows the complete mark lifecycle, including refused imports.
fn machine_marks_import_and_detail_links() {
    let f = setup();
    let account = seed(&f, "pc$@realm");
    let other_account = seed(&f, "other$@realm");
    let device = imported(&f, "asset", None);
    let other = imported(&f, "other", None);
    let version = f
        .store
        .dai_device(CUSTOMER, device, NOON)
        .unwrap()
        .unwrap()
        .version;
    for invalid in [
        "pc@realm",
        "$@realm",
        "a/b$@realm",
        "a\\b$@realm",
        "pc$",
        "pc$@",
        "pc$@r@r",
    ] {
        let before = f.rows(super::super::super::super::DAI_DEVICES);
        let error = f
            .store
            .set_dai_device_machine_account(CUSTOMER, device, version, invalid)
            .unwrap_err();
        assert!(!error.to_string().contains(invalid));
        assert_eq!(
            error.downcast::<DaiDeviceError>().unwrap(),
            DaiDeviceError::InvalidMachineAccount
        );
        assert_eq!(before, f.rows(super::super::super::super::DAI_DEVICES));
    }
    f.dai()
        .change_machine_account(CUSTOMER, device, version, Some(" pc$@realm "), &NOON)
        .unwrap();
    let detail = f.store.dai_device(CUSTOMER, device, NOON).unwrap().unwrap();
    assert_eq!(detail.version, version + 1);
    assert!(
        detail
            .identifiers
            .iter()
            .any(|id| id.account == Some(account))
    );
    assert!(
        detail
            .identifiers
            .iter()
            .filter(|id| id.identifier.kind != crate::DaiIdentifierKind::MachineAccount)
            .all(|id| id.account.is_none())
    );
    assert_eq!(
        f.store
            .dai_account(CUSTOMER, account, NOON)
            .unwrap()
            .unwrap()
            .row
            .machine_device,
        Some(device)
    );
    let identifiers = f.rows(super::super::super::super::DAI_DEVICE_IDENTIFIERS);
    let changes = f.rows(super::super::super::super::DAI_DEVICE_CHANGES);
    f.dai()
        .change_machine_account(
            CUSTOMER,
            device,
            version + 1,
            Some("PC$@REALM"),
            &(NOON + 1),
        )
        .unwrap();
    assert_eq!(
        identifiers,
        f.rows(super::super::super::super::DAI_DEVICE_IDENTIFIERS)
    );
    assert_eq!(
        changes,
        f.rows(super::super::super::super::DAI_DEVICE_CHANGES)
    );
    assert_eq!(
        f.dai()
            .change_machine_account(CUSTOMER, device, version, None, &NOON)
            .unwrap_err()
            .downcast::<DaiDeviceError>()
            .unwrap(),
        DaiDeviceError::StaleDeviceVersion {
            stored: version + 1
        }
    );
    let other_version = f
        .store
        .dai_device(CUSTOMER, other, NOON)
        .unwrap()
        .unwrap()
        .version;
    assert_eq!(
        f.dai()
            .change_machine_account(CUSTOMER, other, other_version, Some("PC$@REALM"), &NOON)
            .unwrap_err()
            .downcast::<DaiDeviceError>()
            .unwrap(),
        DaiDeviceError::MachineAccountHeld { device }
    );
    f.dai()
        .change_machine_account(
            CUSTOMER,
            device,
            version + 1,
            Some("OTHER$@REALM"),
            &(NOON + 2),
        )
        .unwrap();
    assert_eq!(
        f.store
            .dai_account(CUSTOMER, account, NOON)
            .unwrap()
            .unwrap()
            .row
            .machine_device,
        None
    );
    assert_eq!(
        f.store
            .dai_account(CUSTOMER, other_account, NOON)
            .unwrap()
            .unwrap()
            .row
            .machine_device,
        Some(device)
    );
    f.store
        .remove_dai_device_machine_account(CUSTOMER, device, version + 2)
        .unwrap();
    f.store
        .remove_dai_device_machine_account(CUSTOMER, device, version + 3)
        .unwrap();
    assert_eq!(
        f.store
            .dai_device(CUSTOMER, device, NOON)
            .unwrap()
            .unwrap()
            .version,
        version + 3
    );
    let before_import = f.device(device).version;
    let rows = [
        DaiImportRow {
            asset_id: "asset".into(),
            machine_account: Some("pc$@realm".into()),
            ..Default::default()
        },
        DaiImportRow {
            asset_id: "dup".into(),
            machine_account: Some(" PC$@REALM ".into()),
            ..Default::default()
        },
        DaiImportRow {
            asset_id: "bad".into(),
            machine_account: Some("bad".into()),
            ..Default::default()
        },
    ];
    let result = f.dai().import_devices(CUSTOMER, &rows, &NOON).unwrap();
    assert!(matches!(result[0], DaiImportOutcome::Updated { .. }));
    let detail = f.store.dai_device(CUSTOMER, device, NOON).unwrap().unwrap();
    assert_eq!(detail.version, before_import + 1);
    // The changes before it have later times.
    let import = f
        .history(device)
        .into_iter()
        .find(|change| change.version == detail.version)
        .unwrap();
    assert_eq!(import.source, crate::DaiChangeSource::Import);
    assert_eq!(
        result[1],
        DaiImportOutcome::Error(DaiImportRowError::DuplicateMachineAccount)
    );
    assert_eq!(
        result[2],
        DaiImportOutcome::Error(DaiImportRowError::InvalidMachineAccount)
    );
    let result = f
        .dai()
        .import_devices(
            CUSTOMER,
            &[DaiImportRow {
                asset_id: "other".into(),
                machine_account: Some("pc$@realm".into()),
                ..Default::default()
            }],
            &NOON,
        )
        .unwrap();
    assert_eq!(
        result[0],
        DaiImportOutcome::Error(DaiImportRowError::MachineAccountHeld { device })
    );
    imported(&f, "asset", Some(""));
    assert_eq!(
        f.store
            .dai_account(CUSTOMER, account, NOON)
            .unwrap()
            .unwrap()
            .row
            .machine_device,
        Some(device)
    );
}
#[test]
fn search_accounts_exact_first_caps_and_device_priority() {
    let f = setup();
    let exact = seed(&f, "needle");
    for n in 0..25 {
        seed(&f, &format!("a-needle-{n:02}"));
    }
    assert_eq!(
        f.store
            .dai_search(CUSTOMER, "needle", false, NOON)
            .unwrap()
            .matches,
        Vec::new()
    );
    assert_eq!(
        f.store
            .dai_search(CUSTOMER, "n", true, NOON)
            .unwrap()
            .matches,
        Vec::new()
    );
    let found = f
        .store
        .dai_search(CUSTOMER, " NEEDLE ", true, NOON)
        .unwrap();
    assert_eq!(found.matches.len(), 20);
    assert!(found.truncated);
    assert_eq!(found.matches[0].target, DaiSearchTarget::Account(exact));
    for n in 0..100 {
        f.dai()
            .import_devices(
                CUSTOMER,
                &[DaiImportRow {
                    asset_id: format!("asset{n}"),
                    name: Some("needle".into()),
                    ..Default::default()
                }],
                &NOON,
            )
            .unwrap();
    }
    let found = f.store.dai_search(CUSTOMER, "needle", true, NOON).unwrap();
    assert_eq!(found.matches.len(), 100);
    assert!(found.truncated);
    assert_eq!(
        found
            .matches
            .iter()
            .filter(|m| matches!(m.target, DaiSearchTarget::Account(_)))
            .count(),
        20
    );
    for found in &found.matches {
        let name = match found.target {
            DaiSearchTarget::Device(_) => Some("needle"),
            _ => None,
        };
        assert_eq!(found.device_name.as_deref(), name);
    }
}

#[test]
fn machine_marks_follow_aliases_record_release_and_do_not_change_bindings() {
    use super::super::super::device::{AliasReason, AliasRow, alias_key};
    let f = setup();
    let device = imported(&f, "asset", None);
    let old = Uuid::from_u128(42);
    f.put(
        super::super::super::super::DAI_DEVICE_ALIASES,
        &alias_key(CUSTOMER, old),
        &AliasRow {
            current: device,
            time: NOON,
            reason: AliasReason::Merged,
        },
    );
    let version = f.device(device).version;
    let bindings = f.rows(super::super::super::super::DAI_BINDINGS);
    f.dai()
        .change_machine_account(CUSTOMER, old, version, Some("new$@realm"), &NOON)
        .unwrap();
    let detail = f.store.dai_device(CUSTOMER, old, NOON).unwrap().unwrap();
    assert!(detail.alias_followed);
    assert!(detail.identifiers.iter().all(|id| id.account.is_none()));
    let mark = Identifier {
        kind: IdentifierKind::MachineAccount,
        value: "NEW$@REALM".into(),
    };
    assert_eq!(f.identifier(&mark).unwrap().last_confirmed, NOON);
    f.dai()
        .change_machine_account(CUSTOMER, old, version + 1, None, &(NOON + 1))
        .unwrap();
    let released = f.identifier(&mark).unwrap();
    assert_eq!(released.device, None);
    assert_eq!(released.owner_at(NOON), Some(device));
    assert_eq!(released.owner_at(NOON + 1), None);
    assert_eq!(bindings, f.rows(super::super::super::super::DAI_BINDINGS));
    let history = f.history(device);
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].source, crate::DaiChangeSource::Operator);
    assert_eq!(history[0].kind, crate::DaiChangeKind::Changed);
}

#[test]
fn search_matches_forms_once_and_orders_substrings_by_canonical_name() {
    let f = setup();
    let first = seed(&f, "a-match");
    let second = seed(&f, "b-match");
    let exact_form = seed(&f, "z-match");
    let (id, mut row) = f.account("Z-MATCH");
    row.forms = vec!["Match".into(), "MATCH".into(), "another form".into()];
    f.put(
        super::super::super::super::DAI_ACCOUNTS,
        &account_key(CUSTOMER, id),
        &row,
    );
    let found = f.store.dai_search(CUSTOMER, "match", true, NOON).unwrap();
    assert!(!found.truncated);
    assert_eq!(
        found
            .matches
            .into_iter()
            .map(|m| m.target)
            .collect::<Vec<_>>(),
        [
            DaiSearchTarget::Account(exact_form),
            DaiSearchTarget::Account(first),
            DaiSearchTarget::Account(second)
        ]
    );
    assert_eq!(
        f.store
            .dai_search(CUSTOMER, "another form", true, NOON)
            .unwrap()
            .matches[0]
            .target,
        DaiSearchTarget::Account(exact_form)
    );
}

#[test]
fn chained_alias_cursors_and_customer_isolation() {
    let f = setup();
    let account = seed(&f, "alice@realm");
    let old = Uuid::from_u128(10);
    let older = Uuid::from_u128(9);
    for (id, current, changed) in [(old, account, NOON), (older, old, NOON - 1)] {
        f.put(
            super::super::super::super::DAI_ACCOUNT_ALIASES,
            &account_key(CUSTOMER, id),
            &AccountAliasRow { current, changed },
        );
    }
    let row = f.store.dai_account(CUSTOMER, older, NOON).unwrap().unwrap();
    assert_eq!(row.requested, older);
    assert_eq!(row.row.alias_ids, [older, old]);
    for direction in [DaiPageDirection::Forward, DaiPageDirection::Backward] {
        let mut page = request();
        page.direction = direction;
        page.from = Some(older);
        let result = f
            .store
            .dai_accounts(
                CUSTOMER,
                &DaiAccountFilter {
                    name_part: Some("  ".into()),
                    ..Default::default()
                },
                &page,
                NOON,
            )
            .unwrap();
        assert_eq!(result.total, 1);
        assert_eq!(result.rows, Vec::new());
    }
    assert!(
        f.store
            .dai_account(CUSTOMER + 1, account, NOON)
            .unwrap()
            .is_none()
    );
    assert!(
        f.store
            .dai_account_logons(CUSTOMER + 1, older, &request(), NOON)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f.store
            .update_dai_account(
                CUSTOMER + 1,
                account,
                0,
                None,
                Some(DaiOperatorPrivilege::Privileged)
            )
            .unwrap_err()
            .downcast::<DaiAccountError>()
            .unwrap(),
        DaiAccountError::UnknownAccount { account }
    );
    assert_eq!(
        f.store
            .dai_account(CUSTOMER, account, NOON)
            .unwrap()
            .unwrap()
            .row
            .revision,
        0
    );
}

#[test]
fn logon_alias_pages_order_all_tiebreakers_and_exclude_future_dates() {
    let f = setup();
    let account = seed(&f, "alice");
    let old = Uuid::from_u128(42);
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &account_key(CUSTOMER, old),
        &AccountAliasRow {
            current: account,
            changed: NOON,
        },
    );
    let today = date_of(NOON).unwrap();
    let mut expected = Vec::new();
    for date in [today + 1, today, today - 29, today - 30] {
        for source in ["a", "b"] {
            for target in ["a", "b"] {
                for protocol in [0, 1] {
                    let key = LogonKey {
                        account,
                        date,
                        source: source.into(),
                        target: target.into(),
                        protocol,
                    };
                    f.put(
                        super::super::super::super::DAI_LOGONS,
                        &logon_key(CUSTOMER, &key),
                        &counts(1, 2, 3, NOON - 1, NOON),
                    );
                    if date == today || date == today - 29 {
                        expected.push(crate::DaiLogonKey {
                            date,
                            source: source.into(),
                            target: target.into(),
                            protocol,
                        });
                    }
                }
            }
        }
    }
    let mut page = request();
    page.limit = 3;
    let mut actual = Vec::new();
    loop {
        let result = f
            .store
            .dai_account_logons(CUSTOMER, old, &page, NOON)
            .unwrap()
            .unwrap();
        assert_eq!(result.total, expected.len());
        for row in &result.rows {
            assert_eq!((row.success, row.failure, row.unknown), (1, 2, 3));
            assert_eq!((row.first_seen, row.last_seen), (NOON - 1, NOON));
            actual.push(row.key.clone());
        }
        if !result.has_more {
            break;
        }
        page.from = result.rows.last().map(|row| row.key.clone());
    }
    assert_eq!(actual, expected);
}

#[test]
fn service_accounts_keep_operator_kind_and_user_evidence_on_new_logons() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    f.observed(A, &o4("10.0.0.1", "alice", O4::Accepted), m(1), m(2));
    let (account, row) = f.account("ALICE@CORP.EXAMPLE");
    f.store
        .update_dai_account(
            CUSTOMER,
            account,
            row.revision,
            Some(DaiAccountKind::Service),
            None,
        )
        .unwrap();
    let bare = f.rows(super::super::super::super::DAI_ACCOUNT_BARE_NAMES);
    f.observed(A, &o4("10.0.0.2", "alice", O4::Accepted), m(3), m(4));
    let detail = f
        .store
        .dai_account(CUSTOMER, account, NOON)
        .unwrap()
        .unwrap();
    assert_eq!(detail.row.kind, DaiAccountKind::Service);
    assert_eq!(detail.row.kind_source, DaiAccountKindSource::Operator);
    assert_eq!(
        bare,
        f.rows(super::super::super::super::DAI_ACCOUNT_BARE_NAMES)
    );
    assert_eq!(
        f.logons_of(account)
            .iter()
            .map(|(_, row)| row.success)
            .sum::<u64>(),
        2
    );
    assert_eq!(f.account_evidence().len(), 2);
}
