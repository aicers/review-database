//! The `detection scenarios` table.
//!
//! Each row holds one customer's list of detection scenarios, as the writer
//! defined them outside this database, keyed by the customer ID alone. The
//! table keeps no other customer data: the ID is only a key.
//!
//! What the engines report about these scenarios is in the `scenario status`
//! table; see `crate::scenario_status`.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use jiff::Timestamp;
use review_protocol::types::DetectionScenario;
use rocksdb::{OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize};

use crate::{EXCLUSIVE, Map};

/// A customer's detection scenarios, as last replaced.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetectionScenarioList {
    /// The writer's revision of this list. A replacement with a lower
    /// revision is refused.
    pub revision: u64,
    /// The scenarios, in the order of the last accepted replacement.
    pub scenarios: Vec<DetectionScenario>,
    /// When the list was last written.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub stored_at: Timestamp,
}

/// The result of [`DetectionScenarioTable::replace`].
#[derive(Clone, Debug, PartialEq)]
pub enum DetectionScenarioReplaceOutcome {
    /// The list was written. `previous` is the row that was overwritten, read
    /// in the same transaction, or `None` if there was none.
    Written {
        previous: Option<DetectionScenarioList>,
    },
    /// Nothing was written, because the stored row has the higher revision
    /// `stored`.
    Stale { stored: u64 },
}

/// The `detection scenarios` table, holding one [`DetectionScenarioList`] per
/// customer.
///
/// A row is keyed by the customer ID in big-endian byte order.
#[derive(Clone)]
pub struct DetectionScenarioTable<'d> {
    map: Map<'d>,
}

impl<'d> DetectionScenarioTable<'d> {
    /// Opens the `detection scenarios` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::DETECTION_SCENARIOS).map(|map| Self { map })
    }

    /// Returns the detection scenarios of the customer `customer_id`, or
    /// `None` if no list is stored for it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or the stored row cannot
    /// be decoded.
    pub fn get(&self, customer_id: u32) -> Result<Option<DetectionScenarioList>> {
        self.map
            .get(&customer_id.to_be_bytes())?
            .map(|value| decode(customer_id, value.as_ref()))
            .transpose()
    }

    /// Replaces the whole list of the customer `customer_id` with
    /// `scenarios`, recorded at `revision` and the current time.
    ///
    /// A stored row with a higher revision is left as it is, and
    /// [`DetectionScenarioReplaceOutcome::Stale`] reports its revision.
    /// Otherwise the row is written, including when the stored revision is
    /// equal, so resending the same revision is harmless. The comparison and
    /// the write are one transaction, retried on a conflicting write, so of
    /// two concurrent replacements the higher revision is the one that ends up
    /// stored.
    ///
    /// Only that the IDs differ is checked. The number of scenarios, their
    /// names and their YAML are the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns an error if two of `scenarios` have the same ID, in which case
    /// nothing is written; if the stored row cannot be decoded; or if the
    /// database operation fails.
    pub fn replace(
        &self,
        customer_id: u32,
        revision: u64,
        scenarios: Vec<DetectionScenario>,
    ) -> Result<DetectionScenarioReplaceOutcome> {
        let mut ids = HashSet::with_capacity(scenarios.len());
        if let Some(duplicate) = scenarios.iter().find(|scenario| !ids.insert(scenario.id)) {
            bail!(
                "duplicate detection scenario ID {} for customer {customer_id}",
                duplicate.id
            );
        }

        let list = DetectionScenarioList {
            revision,
            scenarios,
            stored_at: Timestamp::now(),
        };
        let value = super::serialize(&list).context("failed to serialize detection scenarios")?;
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let previous = self.get_for_update(&txn, customer_id)?;
            if let Some(stored) = &previous
                && revision < stored.revision
            {
                return Ok(DetectionScenarioReplaceOutcome::Stale {
                    stored: stored.revision,
                });
            }
            txn.put_cf(self.map.cf, customer_id.to_be_bytes(), &value)
                .with_context(|| {
                    format!("failed to write detection scenarios of customer {customer_id}")
                })?;
            txn.commit().with_context(|| {
                format!("failed to replace detection scenarios of customer {customer_id}")
            })?;
            Ok(DetectionScenarioReplaceOutcome::Written { previous })
        })
    }

    /// Removes the list of the customer `customer_id`.
    ///
    /// Returns the removed list, read in the same transaction as the deletion,
    /// or `None` if there was no row. Removing a missing row is not an error.
    /// The statuses of the customer's engines stay; see
    /// [`Store::remove_customer_scenarios`](crate::Store::remove_customer_scenarios)
    /// for the removal of both.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored row cannot be decoded, in which case it
    /// is not removed, or if the database operation fails.
    pub fn remove(&self, customer_id: u32) -> Result<Option<DetectionScenarioList>> {
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let Some(removed) = self.get_for_update(&txn, customer_id)? else {
                return Ok(None);
            };
            txn.delete_cf(self.map.cf, customer_id.to_be_bytes())
                .and_then(|()| txn.commit())
                .with_context(|| {
                    format!("failed to remove detection scenarios of customer {customer_id}")
                })?;
            Ok(Some(removed))
        })
    }

    fn get_for_update(
        &self,
        txn: &Transaction<'_, OptimisticTransactionDB>,
        customer_id: u32,
    ) -> Result<Option<DetectionScenarioList>> {
        txn.get_for_update_cf(self.map.cf, customer_id.to_be_bytes(), EXCLUSIVE)
            .with_context(|| {
                format!("failed to read detection scenarios of customer {customer_id}")
            })?
            .map(|stored| decode(customer_id, &stored))
            .transpose()
    }
}

/// Decodes the stored row of `customer_id`.
pub(crate) fn decode(customer_id: u32, value: &[u8]) -> Result<DetectionScenarioList> {
    super::deserialize(value)
        .with_context(|| format!("failed to decode detection scenarios of customer {customer_id}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use review_protocol::types::{EventCategory, ScenarioState};
    use uuid::Uuid;

    use super::*;
    use crate::{
        Store,
        test::{DbGuard, acquire_db_permit},
    };

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    /// A threat scenario in trial for an odd `id`, and a policy scenario that
    /// is on for an even one.
    fn scenario(id: u128) -> DetectionScenario {
        let odd = id % 2 == 1;
        DetectionScenario {
            id: Uuid::from_u128(id),
            revision: 3,
            name: format!("scenario {id}"),
            category: odd.then_some(EventCategory::Exfiltration),
            state: if odd {
                ScenarioState::Trial
            } else {
                ScenarioState::On
            },
            rule: format!("title: {id}\n"),
        }
    }

    fn raw(table: &DetectionScenarioTable, customer_id: u32) -> Option<Vec<u8>> {
        table
            .map
            .get(&customer_id.to_be_bytes())
            .unwrap()
            .map(|value| value.as_ref().to_vec())
    }

    #[test]
    fn a_list_reads_back_whole_and_in_order() {
        let (_permit, store) = setup_store();
        let table = store.detection_scenarios_map();
        assert_eq!(table.get(7).unwrap(), None);

        let scenarios = vec![scenario(9), scenario(2), scenario(5)];
        let before = Timestamp::now();
        assert_eq!(
            table.replace(7, 0, scenarios.clone()).unwrap(),
            DetectionScenarioReplaceOutcome::Written { previous: None }
        );
        let after = Timestamp::now();
        let stored = table.get(7).unwrap().unwrap();
        assert_eq!(stored.revision, 0);
        assert_eq!(stored.scenarios, scenarios);
        assert!(before <= stored.stored_at && stored.stored_at <= after);
    }

    /// The stored value of a row, written out by hand, so that a field that is
    /// removed, added, moved or retyped shows here.
    #[test]
    fn a_row_has_its_pinned_bytes() {
        let list = DetectionScenarioList {
            revision: 7,
            scenarios: vec![scenario(1), scenario(2)],
            stored_at: Timestamp::from_nanosecond(5).unwrap(),
        };
        let id = |last| [&[16][..], &[0; 15], &[last]].concat();
        let expected = [
            &[7, 2][..],
            &id(1),
            &[3, 10],
            b"scenario 1",
            // `Some(Exfiltration)`, in trial
            &[1, 7, 0],
            &[9],
            b"title: 1\n",
            &id(2),
            &[3, 10],
            b"scenario 2",
            // No category, on
            &[0, 1],
            &[9],
            b"title: 2\n",
            // `stored_at`
            &[10],
        ]
        .concat();
        assert_eq!(super::super::serialize(&list).unwrap(), expected);
        assert_eq!(decode(1, &expected).unwrap(), list);
    }

    #[test]
    fn a_lower_revision_changes_nothing_and_an_equal_or_higher_one_is_stored() {
        let (_permit, store) = setup_store();
        let table = store.detection_scenarios_map();
        table.replace(7, 5, vec![scenario(1)]).unwrap();
        let first = raw(&table, 7);

        assert_eq!(
            table.replace(7, 4, vec![scenario(2)]).unwrap(),
            DetectionScenarioReplaceOutcome::Stale { stored: 5 }
        );
        assert_eq!(raw(&table, 7), first);

        for (revision, scenarios) in [
            (5, vec![scenario(1)]),
            (5, vec![scenario(2)]),
            (6, vec![scenario(3), scenario(1)]),
            (7, Vec::new()),
        ] {
            let previous = table.get(7).unwrap();
            assert_eq!(
                table.replace(7, revision, scenarios.clone()).unwrap(),
                DetectionScenarioReplaceOutcome::Written {
                    previous: previous.clone()
                }
            );
            let stored = table.get(7).unwrap().unwrap();
            assert_eq!((stored.revision, stored.scenarios), (revision, scenarios));
            assert!(stored.stored_at >= previous.unwrap().stored_at);
        }
    }

    #[test]
    fn a_repeated_id_is_refused_and_nothing_is_written() {
        let (_permit, store) = setup_store();
        let table = store.detection_scenarios_map();
        let mut renamed = scenario(1);
        renamed.name = "other".to_string();
        let repeated = vec![scenario(1), scenario(2), renamed];

        let error = table.replace(7, 1, repeated.clone()).unwrap_err();
        assert!(
            error.to_string().contains(&Uuid::from_u128(1).to_string()),
            "{error}"
        );
        assert_eq!(table.get(7).unwrap(), None);

        table.replace(7, 1, vec![scenario(4)]).unwrap();
        let stored = raw(&table, 7);
        table.replace(7, 2, repeated).unwrap_err();
        assert_eq!(raw(&table, 7), stored);

        // Neither a name nor the YAML is checked.
        let mut same_name = scenario(2);
        same_name.name = scenario(1).name;
        same_name.rule = "not: [yaml".to_string();
        table.replace(7, 2, vec![scenario(1), same_name]).unwrap();
    }

    #[test]
    fn customers_have_lists_of_their_own() {
        let (_permit, store) = setup_store();
        let table = store.detection_scenarios_map();
        table.replace(7, 9, vec![scenario(1)]).unwrap();
        table.replace(8, 1, vec![scenario(1), scenario(2)]).unwrap();
        let of_eight = table.get(8).unwrap();

        let removed = table.get(7).unwrap();
        assert!(removed.is_some());
        assert_eq!(table.remove(7).unwrap(), removed);
        assert_eq!(table.remove(7).unwrap(), None);
        assert_eq!(table.get(7).unwrap(), None);
        assert_eq!(table.get(8).unwrap(), of_eight);

        // A removed list leaves no revision behind.
        assert_eq!(
            table.replace(7, 0, Vec::new()).unwrap(),
            DetectionScenarioReplaceOutcome::Written { previous: None }
        );
    }

    #[test]
    fn the_highest_of_concurrent_replacements_ends_up_stored() {
        const WRITERS: u64 = 8;

        let (_permit, store) = setup_store();
        for customer_id in 0..10 {
            let barrier = std::sync::Barrier::new(usize::try_from(WRITERS).unwrap());
            std::thread::scope(|scope| {
                for revision in 1..=WRITERS {
                    let (store, barrier) = (&store, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        store
                            .detection_scenarios_map()
                            .replace(customer_id, revision, vec![scenario(revision.into())])
                            .unwrap();
                    });
                }
            });
            let stored = store.detection_scenarios_map().get(customer_id).unwrap();
            let stored = stored.unwrap();
            assert_eq!(stored.revision, WRITERS);
            assert_eq!(stored.scenarios, [scenario(WRITERS.into())]);
        }
    }
}
