use std::sync::Barrier;

use super::*;
use crate::SentaEndpointShellCloseStatementOutcome::{Already, Inserted};

const RETENTION: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;

fn statement() -> SentaEndpointShellCloseStatement {
    SentaEndpointShellCloseStatement {
        customer_id: CUSTOMER,
        endpoint_id: Uuid::from_u128(10),
        command_id: Uuid::from_u128(20),
        session_id: Uuid::from_u128(30),
        reason: "caller\0reason 🐚".to_string(),
        statement: "  header.payload.signature\r\n\0".to_string(),
        received_at: i64::MIN,
        expires_at: 999,
    }
}

fn prepare(store: &Store) {
    setup_approval(store);
    approve(store).unwrap();
    store
        .insert_senta_endpoint_command(CUSTOMER, &command(20, 10))
        .unwrap();
}

fn stored(store: &Store) -> Option<SentaEndpointShellCloseStatement> {
    let row = statement();
    store
        .senta_endpoint_shell_close_statement_map()
        .get(row.customer_id, row.endpoint_id, row.command_id)
        .unwrap()
}

#[test]
fn insert_once_keeps_every_first_field_and_copies_command_expiry() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    let given = statement();
    let first = SentaEndpointShellCloseStatement {
        expires_at: command(20, 10).expires_at,
        ..given.clone()
    };
    assert_eq!(
        store
            .insert_senta_endpoint_shell_close_statement(&given)
            .unwrap(),
        Inserted(first.clone())
    );
    let before = dump(&store);
    let duplicate = SentaEndpointShellCloseStatement {
        session_id: Uuid::nil(),
        reason: "other".into(),
        statement: "other".into(),
        received_at: i64::MAX,
        expires_at: i64::MAX,
        ..given
    };
    assert_eq!(
        store
            .insert_senta_endpoint_shell_close_statement(&duplicate)
            .unwrap(),
        Already(first.clone())
    );
    assert_eq!(stored(&store), Some(first));
    assert_eq!(dump(&store), before);
}

#[test]
fn refuses_missing_or_mismatched_parents_without_writing() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    let before = dump(&store);
    let given = statement();
    let cases = [
        SentaEndpointShellCloseStatement {
            endpoint_id: Uuid::nil(),
            ..given.clone()
        },
        SentaEndpointShellCloseStatement {
            customer_id: 2,
            ..given.clone()
        },
        SentaEndpointShellCloseStatement {
            command_id: Uuid::nil(),
            ..given.clone()
        },
    ];
    for (index, row) in cases.iter().enumerate() {
        let error = store
            .insert_senta_endpoint_shell_close_statement(row)
            .unwrap_err();
        assert!(matches!(
            (index, error),
            (0, SentaEndpointError::EndpointNotFound { .. })
                | (1, SentaEndpointError::EndpointOfAnotherCustomer { .. })
                | (2, SentaEndpointError::CommandNotFound { .. })
        ));
        assert_eq!(dump(&store), before);
    }
    store
        .insert_senta_endpoint_command(CUSTOMER, &command(21, 10))
        .unwrap();
    let commands = store.senta_endpoint_command_map();
    let txn = store.states.db().transaction();
    commands.write_row(&txn, &command(21, 11)).unwrap();
    txn.commit().unwrap();
    let before = dump(&store);
    let row = SentaEndpointShellCloseStatement {
        command_id: Uuid::from_u128(21),
        ..given
    };
    assert!(matches!(
        store.insert_senta_endpoint_shell_close_statement(&row),
        Err(SentaEndpointError::CommandOfAnotherEndpoint { .. })
    ));
    assert_eq!(dump(&store), before);
}

#[test]
fn deletion_jobs_refuse_new_and_duplicate_statements_even_when_done() {
    for status in [
        CustomerDataDeletionStatus::InProgress,
        CustomerDataDeletionStatus::Succeeded,
    ] {
        for duplicate in [false, true] {
            let (_permit, _db, _backup, store) = setup_store();
            prepare(&store);
            if duplicate {
                store
                    .insert_senta_endpoint_shell_close_statement(&statement())
                    .unwrap();
            }
            store
                .create_customer_data_deletion_job(&job(CUSTOMER, status))
                .unwrap();
            let before = dump(&store);
            assert!(matches!(
                store.insert_senta_endpoint_shell_close_statement(&statement()),
                Err(SentaEndpointError::CustomerDeletion { .. })
            ));
            assert_eq!(dump(&store), before);
        }
    }
}

#[test]
fn concurrent_inserts_return_exactly_one_inserted_and_the_same_stored_row() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    let barrier = Barrier::new(8);
    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|index| {
                let store = &store;
                let barrier = &barrier;
                scope.spawn(move || {
                    let row = SentaEndpointShellCloseStatement {
                        statement: format!("jws-{index}"),
                        received_at: index,
                        ..statement()
                    };
                    barrier.wait();
                    store
                        .insert_senta_endpoint_shell_close_statement(&row)
                        .unwrap()
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Inserted(_)))
            .count(),
        1
    );
    let first = stored(&store).unwrap();
    for result in results {
        match result {
            Inserted(row) | Already(row) => assert_eq!(row, first),
        }
    }
}

#[test]
fn a_commit_conflict_retries_and_returns_the_winner() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    hook_once(
        &store,
        HookPoint::BeforeCommit(Method::InsertShellCloseStatement),
        |store| {
            let row = SentaEndpointShellCloseStatement {
                statement: "winner".into(),
                ..statement()
            };
            assert!(matches!(
                store
                    .insert_senta_endpoint_shell_close_statement(&row)
                    .unwrap(),
                Inserted(_)
            ));
        },
    );
    let result = store
        .insert_senta_endpoint_shell_close_statement(&statement())
        .unwrap();
    assert_eq!(result, Already(stored(&store).unwrap()));
    assert_eq!(stored(&store).unwrap().statement, "winner");
}

#[test]
fn an_insert_racing_a_deletion_job_is_refused_or_precedes_the_job() {
    let (permit, _db, _backup, store) = setup_store();
    prepare(&store);
    hook_once(
        &store,
        HookPoint::BeforeCommit(Method::InsertShellCloseStatement),
        |store| {
            store
                .create_customer_data_deletion_job(&job(
                    CUSTOMER,
                    CustomerDataDeletionStatus::InProgress,
                ))
                .unwrap();
        },
    );
    assert!(matches!(
        store.insert_senta_endpoint_shell_close_statement(&statement()),
        Err(SentaEndpointError::CustomerDeletion { .. })
    ));
    assert_eq!(stored(&store), None);
    drop(store);
    drop(permit);

    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    hook_once(
        &store,
        HookPoint::BeforeCommit(Method::CreateDeletionJob),
        |store| {
            assert!(matches!(
                store
                    .insert_senta_endpoint_shell_close_statement(&statement())
                    .unwrap(),
                Inserted(_)
            ));
        },
    );
    store
        .create_customer_data_deletion_job(&job(CUSTOMER, CustomerDataDeletionStatus::InProgress))
        .unwrap();
    let table = store.senta_endpoint_shell_close_statement_map();
    let job = store
        .customer_data_deletion_map()
        .get(CUSTOMER)
        .unwrap()
        .unwrap();
    assert!(job.endpoint_ids.contains(&statement().endpoint_id));
    for endpoint_id in job.endpoint_ids {
        table.delete_endpoint(CUSTOMER, endpoint_id).unwrap();
    }
    assert_eq!(stored(&store), None);
}

#[test]
fn a_duplicate_racing_a_deletion_job_is_refused_without_changing_the_statement() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    store
        .insert_senta_endpoint_shell_close_statement(&statement())
        .unwrap();
    let first = stored(&store);
    hook_once(
        &store,
        HookPoint::BeforeCommit(Method::InsertShellCloseStatement),
        |store| {
            store
                .create_customer_data_deletion_job(&job(
                    CUSTOMER,
                    CustomerDataDeletionStatus::InProgress,
                ))
                .unwrap();
        },
    );
    assert!(matches!(
        store.insert_senta_endpoint_shell_close_statement(&statement()),
        Err(SentaEndpointError::CustomerDeletion { .. })
    ));
    assert_eq!(stored(&store), first);
}

#[test]
fn removing_a_parent_before_commit_refuses_the_insert() {
    for remove_endpoint in [false, true] {
        let (_permit, _db, _backup, store) = setup_store();
        prepare(&store);
        hook_once(
            &store,
            HookPoint::BeforeCommit(Method::InsertShellCloseStatement),
            move |store| {
                if remove_endpoint {
                    store
                        .senta_endpoint_map()
                        .delete(statement().endpoint_id)
                        .unwrap();
                } else {
                    store
                        .senta_endpoint_command_map()
                        .delete(statement().command_id)
                        .unwrap();
                }
            },
        );
        let result = store.insert_senta_endpoint_shell_close_statement(&statement());
        assert!(matches!(
            (remove_endpoint, result),
            (true, Err(SentaEndpointError::EndpointNotFound { .. }))
                | (false, Err(SentaEndpointError::CommandNotFound { .. }))
        ));
        assert_eq!(stored(&store), None);
    }
}

#[test]
fn errors_before_commit_and_decoding_errors_write_nothing() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    let before = dump(&store);
    store.set_senta_endpoint_hook(Some(Arc::new(|_, point| {
        if point == HookPoint::BeforeCommit(Method::InsertShellCloseStatement) {
            anyhow::bail!("injected commit boundary failure");
        }
        Ok(())
    })));
    assert!(
        store
            .insert_senta_endpoint_shell_close_statement(&statement())
            .is_err()
    );
    assert_eq!(dump(&store), before);
    store.set_senta_endpoint_hook(None);
    let db = store.states.db();
    let cf = db
        .cf_handle(crate::tables::SENTA_ENDPOINT_COMMANDS)
        .unwrap();
    db.put_cf(cf, keys::command(statement().command_id), b"invalid")
        .unwrap();
    let before = dump(&store);
    assert!(
        store
            .insert_senta_endpoint_shell_close_statement(&statement())
            .is_err()
    );
    assert_eq!(dump(&store), before);
    assert_eq!(stored(&store), None);
}

// Seed arbitrary keys directly to check storage isolation independently of ownership guards.
fn seed(store: &Store, row: &SentaEndpointShellCloseStatement) {
    let table = store.senta_endpoint_shell_close_statement_map();
    let txn = store.states.db().transaction();
    table.write_row(&txn, row).unwrap();
    txn.commit().unwrap();
}

#[test]
fn reads_and_deletes_isolate_customers_endpoints_and_commands() {
    let (_permit, _db, _backup, store) = setup_store();
    let rows = [
        statement(),
        SentaEndpointShellCloseStatement {
            command_id: Uuid::from_u128(21),
            ..statement()
        },
        SentaEndpointShellCloseStatement {
            endpoint_id: Uuid::from_u128(11),
            ..statement()
        },
        SentaEndpointShellCloseStatement {
            customer_id: 2,
            ..statement()
        },
    ];
    for row in &rows {
        seed(&store, row);
    }
    let table = store.senta_endpoint_shell_close_statement_map();
    let first = rows.first().unwrap();
    assert_eq!(stored(&store), Some(first.clone()));
    assert_eq!(
        table.of_endpoint(CUSTOMER, first.endpoint_id).unwrap(),
        rows.get(..2).unwrap()
    );
    assert_eq!(
        table.of_endpoint(2, first.endpoint_id).unwrap(),
        [rows.get(3).unwrap().clone()]
    );
    assert_eq!(
        table.of_endpoint(3, first.endpoint_id).unwrap(),
        Vec::<SentaEndpointShellCloseStatement>::new()
    );
    assert_eq!(
        table.get(CUSTOMER, first.endpoint_id, Uuid::nil()).unwrap(),
        None
    );
    assert_eq!(
        table
            .delete(CUSTOMER, first.endpoint_id, first.command_id)
            .unwrap(),
        1
    );
    assert_eq!(
        table
            .delete(CUSTOMER, first.endpoint_id, first.command_id)
            .unwrap(),
        0
    );
    assert_eq!(
        table.delete_endpoint(CUSTOMER, first.endpoint_id).unwrap(),
        1
    );
    assert_eq!(
        table.delete_endpoint(CUSTOMER, first.endpoint_id).unwrap(),
        0
    );
    assert_eq!(
        table.of_endpoint(CUSTOMER, Uuid::from_u128(11)).unwrap(),
        [rows.get(2).unwrap().clone()]
    );
    assert_eq!(
        table.of_endpoint(2, first.endpoint_id).unwrap(),
        [rows.get(3).unwrap().clone()]
    );
}

#[test]
fn retention_is_strict_and_saturates_at_extreme_times() {
    let (_permit, _db, _backup, store) = setup_store();
    let table = store.senta_endpoint_shell_close_statement_map();
    for expires_at in [i64::MIN, -RETENTION, 40, i64::MAX - RETENTION, i64::MAX] {
        let row = SentaEndpointShellCloseStatement {
            expires_at,
            ..statement()
        };
        seed(&store, &row);
        let boundary = expires_at.saturating_add(RETENTION);
        assert_eq!(table.purge(boundary - 1).unwrap(), 0);
        assert_eq!(table.purge(boundary).unwrap(), 0);
        assert_eq!(stored(&store), Some(row));
        if boundary < i64::MAX {
            assert_eq!(table.purge(boundary + 1).unwrap(), 1);
            assert_eq!(stored(&store), None);
        } else {
            assert_eq!(
                table
                    .delete(CUSTOMER, statement().endpoint_id, statement().command_id)
                    .unwrap(),
                1
            );
        }
    }
    assert_eq!(table.purge(i64::MAX).unwrap(), 0);
}

#[test]
fn statement_survives_reopen_backup_and_online_restore() {
    let (_permit, db, backup, mut store) = setup_store();
    prepare(&store);
    store
        .insert_senta_endpoint_shell_close_statement(&statement())
        .unwrap();
    let first = stored(&store).unwrap();
    store.backup(false, 1).unwrap();
    store
        .senta_endpoint_shell_close_statement_map()
        .delete_endpoint(CUSTOMER, first.endpoint_id)
        .unwrap();
    assert_eq!(stored(&store), None);
    store.restore_from_latest_backup().unwrap();
    assert_eq!(stored(&store), Some(first.clone()));
    drop(store);
    let store = Store::new(db.path(), backup.path(), None).unwrap();
    assert_eq!(stored(&store), Some(first));
}

#[test]
fn malformed_statements_fail_without_overwrite_or_partial_retention_delete() {
    let (_permit, _db, _backup, store) = setup_store();
    prepare(&store);
    store
        .insert_senta_endpoint_shell_close_statement(&statement())
        .unwrap();
    let db = store.states.db();
    let cf = db
        .cf_handle(crate::tables::SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS)
        .unwrap();
    let bad_key = crate::tables::shell_close_statement_key(
        CUSTOMER,
        statement().endpoint_id,
        Uuid::from_u128(21),
    );
    db.put_cf(cf, &bad_key, b"invalid").unwrap();
    let before = dump(&store);
    let table = store.senta_endpoint_shell_close_statement_map();
    assert!(table.purge(i64::MAX).is_err());
    assert_eq!(dump(&store), before);
    assert!(
        table
            .of_endpoint(CUSTOMER, statement().endpoint_id)
            .is_err()
    );
    let corrupt = SentaEndpointShellCloseStatement {
        command_id: Uuid::from_u128(21),
        ..statement()
    };
    store
        .insert_senta_endpoint_command(CUSTOMER, &command(21, 10))
        .unwrap();
    let before = dump(&store);
    assert!(
        store
            .insert_senta_endpoint_shell_close_statement(&corrupt)
            .is_err()
    );
    assert_eq!(dump(&store), before);
    // Per-endpoint deletion removes even undecodable values.
    assert_eq!(
        table
            .delete_endpoint(CUSTOMER, statement().endpoint_id)
            .unwrap(),
        2
    );
}

#[test]
fn key_encoding_orders_customer_then_endpoint_then_command() {
    let key = crate::tables::shell_close_statement_key;
    let mut keys = Vec::new();
    for customer_id in [1, 2, 256, u32::MAX] {
        for endpoint_id in [Uuid::from_u128(1), Uuid::from_u128(256)] {
            for command_id in [Uuid::from_u128(1), Uuid::from_u128(256)] {
                let encoded = key(customer_id, endpoint_id, command_id);
                let mut expected = customer_id.to_be_bytes().to_vec();
                expected.extend_from_slice(endpoint_id.as_bytes());
                expected.extend_from_slice(command_id.as_bytes());
                assert_eq!(encoded, expected);
                keys.push(encoded);
            }
        }
    }
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, keys);
}
