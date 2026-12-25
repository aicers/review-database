//! The `packet_holds` table.
//!
//! A hold marks a time range whose packets some sensors of a customer must not
//! delete. Each hold is one row, keyed by the customer ID, big-endian, and the
//! 16 bytes of the hold's ID, so the holds of a customer are next to each other.

use std::collections::HashSet;

use anyhow::{Context, Result};
use jiff::Timestamp;
use rocksdb::{
    IteratorMode, OptimisticTransactionDB, PrefixRange, ReadOptions, WriteBatchWithTransaction,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{EXCLUSIVE, Map, timestamp::ts_nanoseconds_exact};

/// A mark on a time range whose packets the sensors must not delete.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketHold {
    /// The ID, unique within the customer. The caller chooses it, because
    /// sensors are told of a hold before it is stored.
    pub id: Uuid,
    /// The names of the sensors that keep the packets, in the order they were
    /// given.
    pub sensors: Vec<String>,
    /// The start of the time range, which is in the range.
    #[serde(with = "ts_nanoseconds_exact")]
    pub start: Timestamp,
    /// The end of the time range, which is not in the range.
    #[serde(with = "ts_nanoseconds_exact")]
    pub end: Timestamp,
    /// A text; may be empty.
    pub memo: String,
    /// The account that made the hold.
    pub marked_by: String,
    /// When the hold was made.
    #[serde(with = "ts_nanoseconds_exact")]
    pub marked_at: Timestamp,
}

/// A refusal of a write to the `packet_holds` table.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it. If a write is refused for several reasons,
/// the first in the order of the variants is returned.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PacketHoldError {
    /// The hold lists no sensor.
    #[error("a packet hold must list at least one sensor")]
    NoSensors,
    /// A sensor, the first that appears again, is listed twice.
    #[error("the sensor {sensor:?} is listed twice")]
    DuplicateSensor { sensor: String },
    /// The start is not before the end.
    #[error("the start {start} is not before the end {end}")]
    StartNotBeforeEnd { start: Timestamp, end: Timestamp },
    /// The customer already has a hold with this ID.
    #[error("customer {customer_id} already has a packet hold {id}")]
    AlreadyExists { customer_id: u32, id: Uuid },
    /// The customer has no hold with this ID.
    #[error("customer {customer_id} has no packet hold {id}")]
    NotFound { customer_id: u32, id: Uuid },
}

/// The `packet_holds` table, holding the [`PacketHold`]s of each customer.
///
/// Every method works on the holds of the one customer it is given, and
/// neither returns nor changes those of another, even if both have one with
/// the same ID. A hold is never edited: it is added and removed.
///
/// # Left to the caller
///
/// The table does not check that a sensor exists, belongs to the customer or
/// stores packets, nor that the end has passed. A caller that needs this must
/// check it before the write. The table also tells no sensor of a hold or of
/// its removal, and the deletion of a customer's data must call
/// [`remove_all`](Self::remove_all).
///
/// # Refusals
///
/// Each write is atomic, and adding or removing one hold is retried on a
/// conflicting write, so of two concurrent additions with the same customer
/// and ID only one succeeds. A refused write changes nothing and returns a
/// [`PacketHoldError`].
///
/// # Backups
///
/// Restoring a backup also restores the holds of that time. Holds removed since
/// are back, and holds added since are lost: sensors release them 24 hours
/// after they are sent the restored list, unless someone adds them again.
#[derive(Clone)]
pub struct PacketHoldTable<'d> {
    map: Map<'d>,
}

impl<'d> PacketHoldTable<'d> {
    /// Opens the `packet_holds` table in the database.
    ///
    /// Returns `None` if it does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::PACKET_HOLDS).map(|map| Self { map })
    }

    /// Returns the holds of the customer `customer_id`, in ascending order of
    /// their IDs.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored hold cannot be
    /// decoded.
    pub fn list(&self, customer_id: u32) -> Result<Vec<PacketHold>> {
        self.map
            .db
            .iterator_cf_opt(self.map.cf, of_customer(customer_id), IteratorMode::Start)
            .map(|row| {
                let (_, value) = row.with_context(|| {
                    format!("failed to read packet holds of customer {customer_id}")
                })?;
                decode(customer_id, &value)
            })
            .collect()
    }

    /// Returns the hold `id` of the customer `customer_id`, or `None` if the
    /// customer has no such hold.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored hold cannot
    /// be decoded.
    pub fn get(&self, customer_id: u32, id: Uuid) -> Result<Option<PacketHold>> {
        self.map
            .get(&key(customer_id, id))?
            .map(|value| decode(customer_id, value.as_ref()))
            .transpose()
    }

    /// Adds `hold` to the customer `customer_id`.
    ///
    /// # Errors
    ///
    /// Returns a [`PacketHoldError`], and writes nothing, if the hold lists no
    /// sensor or one twice, if its start is not before its end, or if the
    /// customer already has a hold with its ID.
    ///
    /// Returns an error if the database operation fails.
    pub fn add(&self, customer_id: u32, hold: &PacketHold) -> Result<()> {
        check(hold)?;
        let id = hold.id;
        let key = key(customer_id, id);
        let value = super::serialize(hold)?;
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            if txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .with_context(|| format!("failed to read packet hold {id}"))?
                .is_some()
            {
                return Err(PacketHoldError::AlreadyExists { customer_id, id }.into());
            }
            txn.put_cf(self.map.cf, &key, &value)
                .with_context(|| format!("failed to write packet hold {id}"))?;
            txn.commit()
                .with_context(|| format!("failed to commit packet hold {id}"))
        })
    }

    /// Removes the hold `id` of the customer `customer_id` and returns it.
    ///
    /// # Errors
    ///
    /// Returns [`PacketHoldError::NotFound`] if the customer has no hold `id`.
    ///
    /// Returns an error if the stored hold cannot be decoded or the database
    /// operation fails.
    pub fn remove(&self, customer_id: u32, id: Uuid) -> Result<PacketHold> {
        let key = key(customer_id, id);
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let value = txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .with_context(|| format!("failed to read packet hold {id}"))?
                .ok_or(PacketHoldError::NotFound { customer_id, id })?;
            let hold = decode(customer_id, &value)?;
            txn.delete_cf(self.map.cf, &key)
                .with_context(|| format!("failed to remove packet hold {id}"))?;
            txn.commit()
                .with_context(|| format!("failed to commit the removal of packet hold {id}"))?;
            Ok(hold)
        })
    }

    /// Removes every hold of the customer `customer_id`, for the deletion of
    /// that customer's data.
    ///
    /// It succeeds when there are none, so an interrupted deletion can run
    /// again.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn remove_all(&self, customer_id: u32) -> Result<()> {
        let mut batch = WriteBatchWithTransaction::<true>::default();
        for row in
            self.map
                .db
                .iterator_cf_opt(self.map.cf, of_customer(customer_id), IteratorMode::Start)
        {
            // The value is not decoded, so a row that cannot be is removed too.
            let (key, _) = row.with_context(|| {
                format!("failed to read packet holds of customer {customer_id}")
            })?;
            batch.delete_cf(self.map.cf, key);
        }
        self.map
            .db
            .write(batch)
            .with_context(|| format!("failed to remove packet holds of customer {customer_id}"))
    }
}

/// Returns the key of the hold `id` of `customer_id`.
fn key(customer_id: u32, id: Uuid) -> Vec<u8> {
    [&customer_id.to_be_bytes()[..], id.as_bytes()].concat()
}

/// Returns the options of an iterator over the rows of `customer_id` only.
fn of_customer(customer_id: u32) -> ReadOptions {
    let mut options = ReadOptions::default();
    options.set_iterate_range(PrefixRange(customer_id.to_be_bytes()));
    options
}

/// Checks what `hold` must fulfil whatever other holds there are.
fn check(hold: &PacketHold) -> Result<(), PacketHoldError> {
    if hold.sensors.is_empty() {
        return Err(PacketHoldError::NoSensors);
    }
    let mut seen = HashSet::with_capacity(hold.sensors.len());
    if let Some(sensor) = hold.sensors.iter().find(|sensor| !seen.insert(*sensor)) {
        return Err(PacketHoldError::DuplicateSensor {
            sensor: sensor.clone(),
        });
    }
    if hold.start >= hold.end {
        return Err(PacketHoldError::StartNotBeforeEnd {
            start: hold.start,
            end: hold.end,
        });
    }
    Ok(())
}

/// Decodes a stored hold of `customer_id`.
fn decode(customer_id: u32, value: &[u8]) -> Result<PacketHold> {
    super::deserialize(value)
        .with_context(|| format!("failed to decode a packet hold of customer {customer_id}"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::Store;
    use crate::test::{DbGuard, acquire_db_permit};

    struct TestStore {
        store: Store,
        _dirs: [tempfile::TempDir; 2],
        _permit: DbGuard<'static>,
    }

    fn setup_store() -> TestStore {
        let permit = acquire_db_permit();
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        TestStore {
            store: open(dirs[0].path(), dirs[1].path()),
            _dirs: dirs,
            _permit: permit,
        }
    }

    fn open(data: &Path, backup: &Path) -> Store {
        Store::new(data, backup, None).unwrap()
    }

    fn time(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    /// A hold on two sensors, not in name order, with times that differ from
    /// whole microseconds.
    fn hold(id: u128) -> PacketHold {
        PacketHold {
            id: Uuid::from_u128(id),
            sensors: vec!["piglet.b".to_string(), "piglet.a".to_string()],
            start: time("2026-12-24T01:02:03.123456789Z"),
            end: time("2026-12-24T01:02:03.12345679Z"),
            memo: "사건 7".to_string(),
            marked_by: "alice".to_string(),
            marked_at: time("2026-12-25T00:00:00.000000001Z"),
        }
    }

    /// Every stored byte of the table.
    fn raw(table: &PacketHoldTable) -> Vec<[Vec<u8>; 2]> {
        table
            .map
            .db
            .iterator_cf(table.map.cf, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.unwrap();
                [key.to_vec(), value.to_vec()]
            })
            .collect()
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T>) -> PacketHoldError {
        result
            .unwrap_err()
            .downcast_ref::<PacketHoldError>()
            .expect("the write is refused with a `PacketHoldError`")
            .clone()
    }

    /// Asserts that `write` is refused with `expected` and changes nothing.
    fn assert_refused<T: std::fmt::Debug>(
        table: &PacketHoldTable,
        expected: &PacketHoldError,
        write: impl FnOnce() -> Result<T>,
    ) {
        let before = raw(table);
        assert_eq!(&refusal(write()), expected);
        assert_eq!(raw(table), before);
    }

    #[test]
    fn a_new_store_has_no_holds() {
        let test = setup_store();
        let table = test.store.packet_holds_map();
        assert_eq!(table.list(1).unwrap(), []);
        assert_eq!(table.get(1, Uuid::nil()).unwrap(), None);
    }

    #[test]
    fn holds_read_back_as_stored_also_after_reopening() {
        let _permit = acquire_db_permit();
        let data = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let first = hold(1);
        // Times before the epoch and past the range of `i64` nanoseconds.
        let second = PacketHold {
            start: time("1969-12-31T23:59:59.999999999Z"),
            end: Timestamp::MAX,
            marked_at: Timestamp::MIN,
            memo: String::new(),
            ..hold(2)
        };

        let store = open(data.path(), backup.path());
        let table = store.packet_holds_map();
        table.add(1, &second).unwrap();
        table.add(1, &first).unwrap();
        let expected = [first, second];
        assert_eq!(table.list(1).unwrap(), expected);
        drop(store);

        let store = open(data.path(), backup.path());
        let table = store.packet_holds_map();
        assert_eq!(table.list(1).unwrap(), expected);
        for hold in expected {
            assert_eq!(table.get(1, hold.id).unwrap(), Some(hold));
        }
    }

    #[test]
    fn each_refusal_can_be_told_apart_and_changes_nothing() {
        let test = setup_store();
        let table = test.store.packet_holds_map();
        let stored = hold(1);
        table.add(1, &stored).unwrap();
        let id = stored.id;

        // Each has the reasons of the later ones too, and the first is returned.
        let same_time = PacketHold {
            end: stored.start,
            memo: "other".to_string(),
            ..stored.clone()
        };
        let twice = PacketHold {
            sensors: ["b", "a", "a", "b"].map(str::to_string).to_vec(),
            ..same_time.clone()
        };
        let none = PacketHold {
            sensors: Vec::new(),
            ..same_time.clone()
        };
        let reversed = PacketHold {
            start: stored.end,
            end: stored.start,
            ..hold(2)
        };
        let again = PacketHold {
            memo: "other".to_string(),
            ..stored.clone()
        };
        for (hold, expected) in [
            (none, PacketHoldError::NoSensors),
            (
                twice,
                PacketHoldError::DuplicateSensor {
                    sensor: "a".to_string(),
                },
            ),
            (
                same_time,
                PacketHoldError::StartNotBeforeEnd {
                    start: stored.start,
                    end: stored.start,
                },
            ),
            (
                reversed,
                PacketHoldError::StartNotBeforeEnd {
                    start: stored.end,
                    end: stored.start,
                },
            ),
            (again, PacketHoldError::AlreadyExists { customer_id: 1, id }),
        ] {
            assert_refused(&table, &expected, || table.add(1, &hold));
        }

        let id = Uuid::from_u128(2);
        let missing = PacketHoldError::NotFound { customer_id: 1, id };
        assert_refused(&table, &missing, || table.remove(1, id));
        assert_eq!(table.list(1).unwrap(), [stored]);
    }

    #[test]
    fn a_removed_hold_is_returned_and_its_id_is_free() {
        let test = setup_store();
        let table = test.store.packet_holds_map();
        table.add(1, &hold(1)).unwrap();
        table.add(1, &hold(2)).unwrap();

        let id = hold(1).id;
        assert_eq!(table.remove(1, id).unwrap(), hold(1));
        assert_eq!(table.get(1, id).unwrap(), None);
        assert_eq!(table.list(1).unwrap(), [hold(2)]);
        let missing = PacketHoldError::NotFound { customer_id: 1, id };
        assert_refused(&table, &missing, || table.remove(1, id));
        table.add(1, &hold(1)).unwrap();
        assert_eq!(table.list(1).unwrap(), [hold(1), hold(2)]);
    }

    #[test]
    fn customers_do_not_see_or_remove_the_holds_of_each_other() {
        let test = setup_store();
        let table = test.store.packet_holds_map();
        let of_second = PacketHold {
            memo: "second".to_string(),
            ..hold(1)
        };
        table.add(1, &hold(1)).unwrap();
        table.add(2, &of_second).unwrap();
        table.add(1, &hold(2)).unwrap();
        assert_eq!(table.list(1).unwrap(), [hold(1), hold(2)]);
        assert_eq!(table.list(2).unwrap(), std::slice::from_ref(&of_second));
        assert_eq!(table.get(2, of_second.id).unwrap(), Some(of_second.clone()));

        // A hold that only customer 1 has.
        let id = hold(2).id;
        assert_eq!(table.get(2, id).unwrap(), None);
        let missing = PacketHoldError::NotFound { customer_id: 2, id };
        assert_refused(&table, &missing, || table.remove(2, id));

        // One that both have.
        assert_eq!(table.remove(2, of_second.id).unwrap(), of_second);
        assert_eq!(table.list(2).unwrap(), []);
        assert_eq!(table.list(1).unwrap(), [hold(1), hold(2)]);
    }

    #[test]
    fn removing_all_holds_of_a_customer_leaves_those_of_others() {
        // Customers whose big-endian keys share all but one byte.
        const OTHERS: [u32; 4] = [0, 2, 256, u32::MAX];

        let test = setup_store();
        let table = test.store.packet_holds_map();
        for customer_id in OTHERS.into_iter().chain([1]) {
            for id in [0, 1, u128::MAX] {
                table.add(customer_id, &hold(id)).unwrap();
            }
        }
        for _ in 0..2 {
            table.remove_all(1).unwrap();
            assert_eq!(table.list(1).unwrap(), []);
            for customer_id in OTHERS {
                assert_eq!(table.list(customer_id).unwrap().len(), 3);
            }
        }
        // The customer with the last keys of the table.
        table.remove_all(u32::MAX).unwrap();
        assert_eq!(table.list(u32::MAX).unwrap(), []);
        assert_eq!(table.list(256).unwrap().len(), 3);
    }

    #[test]
    fn an_undecodable_row_is_reported_and_can_be_removed() {
        let test = setup_store();
        let table = test.store.packet_holds_map();
        let id = Uuid::from_u128(1);
        table.map.put(&key(1, id), &[0xff; 3]).unwrap();
        table.add(2, &hold(1)).unwrap();

        assert!(table.list(1).is_err());
        assert!(table.get(1, id).is_err());
        assert!(table.remove(1, id).is_err());
        assert_eq!(table.list(2).unwrap(), [hold(1)]);
        table.remove_all(1).unwrap();
        assert_eq!(table.list(1).unwrap(), []);
    }

    #[test]
    fn only_one_of_two_concurrent_additions_of_an_id_succeeds() {
        let test = setup_store();
        let store = &test.store;
        for round in 0..50 {
            let holds = ["x", "y"].map(|memo| PacketHold {
                memo: memo.to_string(),
                ..hold(round)
            });
            let barrier = std::sync::Barrier::new(2);
            let results = std::thread::scope(|scope| {
                holds
                    .each_ref()
                    .map(|hold| {
                        let barrier = &barrier;
                        scope.spawn(move || {
                            barrier.wait();
                            store.packet_holds_map().add(1, hold)
                        })
                    })
                    .map(|handle| handle.join().unwrap())
            });
            let id = Uuid::from_u128(round);
            let stored = store.packet_holds_map().get(1, id).unwrap().unwrap();
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            for (result, hold) in results.into_iter().zip(holds) {
                if result.is_ok() {
                    assert_eq!(stored, hold);
                } else {
                    let taken = PacketHoldError::AlreadyExists { customer_id: 1, id };
                    assert_eq!(refusal(result), taken);
                }
            }
        }
    }

    #[test]
    fn concurrent_additions_of_different_ids_are_all_stored() {
        const THREADS: u128 = 4;
        const EACH: u128 = 25;

        let test = setup_store();
        let store = &test.store;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                scope.spawn(move || {
                    for i in 0..EACH {
                        let hold = hold(i * THREADS + thread);
                        store.packet_holds_map().add(1, &hold).unwrap();
                    }
                });
            }
        });
        let expected: Vec<_> = (0..THREADS * EACH).map(hold).collect();
        assert_eq!(store.packet_holds_map().list(1).unwrap(), expected);
    }
}
