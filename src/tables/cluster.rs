use std::{cmp::Reverse, mem::size_of};

use anyhow::{Context, Result, anyhow};
use jiff::Timestamp;
use regex::{Regex, RegexBuilder};
use review_protocol::types::RuleLikeness;
use rocksdb::{Direction, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};

use crate::{
    ClusterColumnValue, ClusterFirstSeen, ClusterValue, EntryError, Iterable, Map, Table,
    UniqueKey, tables::Value as ValueTrait, timestamp::ts_nanoseconds_saturating_option,
    types::FromKeyValue,
};

/// A cluster and its recorded analysis results.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Cluster {
    pub model_id: u32,
    pub id: u32,
    pub category_id: i32,
    pub detector_id: i32,
    pub event_ids: Vec<i64>,
    pub sensors: Vec<String>,
    pub labels: Option<Vec<String>>,
    pub qualifier_id: i32,
    pub status_id: i32,
    pub signature: String,
    pub size: i64,
    pub score: Option<f64>,
    pub last_modification_time: Option<Timestamp>,
    /// The latest completed comparison of the cluster with the words of the
    /// public signature rules, always a
    /// [`Compared`](RuleLikeness::Compared); `None` if the cluster never got
    /// one.
    ///
    /// It is stored and returned as received. Whether it was made with the
    /// rules now in use is for the reader to tell, by comparing its
    /// `rules_digest` with
    /// [`Store::rule_outlines_digest`](crate::Store::rule_outlines_digest).
    pub rule_likeness: Option<RuleLikeness>,
    /// When the cluster was made, as recorded by the engine.
    pub first_seen: ClusterFirstSeen,
    /// The column values of the members when the cluster was made. An empty
    /// list means that no values are recorded.
    pub column_values: Vec<ClusterColumnValue>,
}

impl<'d> Table<'d, Cluster> {
    /// Opens the `cluster` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::CLUSTER).map(Table::new)
    }

    /// Counts the number of clusters matching the given conditions.
    ///
    /// All supplied conditions must match. An empty id list matches nothing.
    /// `first_seen_start` includes only `At` times at or after it.
    /// `search` contains text and an optional column number to exclude: it
    /// matches the signature or a `Common` value, ignoring Unicode case.
    /// ASCII digits alone must equal a whole `Common` value; the signature
    /// always uses a substring match. `Median` and `Missing` never match.
    /// Text is used as given; trimming it or removing a suffix such as `/tcp`
    /// is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails, a stored record cannot be decoded,
    /// or the search text exceeds the regex engine's compilation limits.
    // Separate optional conditions keep the list and count APIs consistent.
    #[allow(clippy::too_many_arguments)]
    pub fn count_clusters(
        &self,
        model: u32,
        categories: Option<&[i32]>,
        detectors: Option<&[i32]>,
        qualifiers: Option<&[i32]>,
        statuses: Option<&[i32]>,
        ids: Option<&[u32]>,
        first_seen_start: Option<i64>,
        search: Option<(&str, Option<u32>)>,
    ) -> Result<usize> {
        let search = search
            .map(|(text, column)| ClusterSearch::new(text, column))
            .transpose()?;
        let prefix = model.to_be_bytes();
        self.prefix_iter(Direction::Forward, None, &prefix)
            .try_fold(0, |count, item| {
                let cluster = item?;
                Ok(count
                    + usize::from(matches_cluster(
                        &cluster,
                        categories,
                        detectors,
                        qualifiers,
                        statuses,
                        ids,
                        first_seen_start,
                        search.as_ref(),
                    )))
            })
    }

    /// Updates the cluster with the given ID, keeping its rule likeness, first-seen
    /// time and column values.
    ///
    /// Only the given fields and the last modification time change. If the
    /// cluster is written concurrently, the update is applied again to what
    /// that write stored.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::NotFound`] inside the error if the cluster is not
    /// stored. Returns an error if there is nothing to update, or if a database
    /// operation fails.
    pub fn update_cluster(
        &self,
        model_id: u32,
        id: u32,
        category: Option<i32>,
        qualifier: Option<i32>,
        status: Option<i32>,
    ) -> Result<()> {
        if category.is_none() && qualifier.is_none() && status.is_none() {
            return Err(anyhow!("no update fields provided"));
        }

        let key = Key {
            model_id,
            cluster_id: id,
        }
        .to_bytes();
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let Some(value) = txn.get_for_update_cf(self.map.cf, &key, crate::EXCLUSIVE)? else {
                return Err(anyhow::Error::new(EntryError::NotFound).context(format!(
                    "cluster with model_id {model_id} and id {id} not found"
                )));
            };
            let mut entry: Cluster = FromKeyValue::from_key_value(&key, value.as_ref())?;
            if let Some(category) = category {
                entry.category_id = category;
            }
            if let Some(qualifier) = qualifier {
                entry.qualifier_id = qualifier;
            }
            if let Some(status) = status {
                entry.status_id = status;
            }

            entry.last_modification_time = Some(Timestamp::now());
            self.put_with_transaction(&entry, &txn)?;
            #[cfg(test)]
            super::run_hook(super::HookPoint::EntryCommit, self.map.db);
            txn.commit().context("failed to update cluster")?;
            Ok(())
        })
    }

    /// Updates the clusters with the given cluster IDs. Retain only the top `max_event_id_num` event IDs per cluster.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails or accumulating a cluster
    /// size overflows `i64`. No updates are committed on error.
    #[cfg(test)]
    pub(crate) fn update_clusters(
        &self,
        updates: &[crate::UpdateClusterRequest],
        model_id: u32,
        max_event_id_num: usize,
    ) -> Result<()> {
        let txn = self.map.db.transaction();
        self.update_clusters_with_transaction(updates, model_id, max_event_id_num, &txn)?;
        Ok(txn.commit()?)
    }

    /// Applies `updates` to the clusters of `model_id` within a transaction,
    /// retaining only the top `max_event_id_num` event IDs per cluster.
    ///
    /// Every cluster read here is read for update, so a concurrent write of
    /// it makes the transaction fail to commit rather than be overwritten.
    ///
    /// First-seen time and column values are replaced as received, including
    /// `Unknown` and an empty list.
    ///
    /// The rule likeness of an update replaces the stored one as a whole if it
    /// is a [`RuleLikeness::Compared`], and is ignored otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails or accumulating a cluster
    /// size overflows `i64`.
    pub(crate) fn update_clusters_with_transaction(
        &self,
        updates: &[crate::UpdateClusterRequest],
        model_id: u32,
        max_event_id_num: usize,
        txn: &rocksdb::Transaction<OptimisticTransactionDB>,
    ) -> Result<()> {
        let now = Timestamp::now();
        for update in updates {
            let key = Key {
                model_id,
                cluster_id: update.cluster_id,
            }
            .to_bytes();
            let compared = update
                .rule_likeness
                .as_ref()
                .filter(|likeness| matches!(likeness, RuleLikeness::Compared { .. }));

            let Some(value) = txn.get_for_update_cf(self.map.cf, &key, crate::EXCLUSIVE)? else {
                let mut event_ids = update.event_ids.clone();
                event_ids.sort_unstable_by_key(|(id, _)| Reverse(*id));
                let (event_ids, sensors) = event_ids.into_iter().take(max_event_id_num).unzip();

                let entry = Cluster {
                    model_id,
                    id: update.cluster_id,
                    category_id: 1, // default to "Uncategorized"
                    detector_id: update.detector_id,
                    event_ids,
                    sensors,
                    labels: update.labels.clone(),
                    qualifier_id: 1, // default to "Unqualified"
                    status_id: update.status_id,
                    signature: update.signature.clone(),
                    size: update.size,
                    score: update.score,
                    last_modification_time: Some(now),
                    rule_likeness: compared.cloned(),
                    first_seen: update.first_seen,
                    column_values: update.column_values.clone(),
                };
                // Another insert of it since the read above makes the commit conflict.
                self.put_with_transaction(&entry, txn)?;
                continue;
            };
            let mut entry: Cluster = FromKeyValue::from_key_value(&key, value.as_ref())?;

            let mut event_ids: Vec<_> = entry
                .event_ids
                .iter()
                .zip(entry.sensors.iter())
                .chain(update.event_ids.iter().map(|item| (&item.0, &item.1)))
                .collect();
            event_ids.sort_unstable_by_key(|(id, _)| Reverse(**id));
            let (event_ids, sensors): (Vec<_>, Vec<_>) = event_ids
                .into_iter()
                .take(max_event_id_num)
                .map(|item| (*item.0, item.1.clone()))
                .unzip();

            entry.event_ids = event_ids;
            entry.sensors = sensors;

            entry.status_id = update.status_id;

            if let Some(labels) = &update.labels {
                entry.labels = Some(labels.clone());
            }

            entry.signature.clone_from(&update.signature);
            entry.first_seen = update.first_seen;
            entry.column_values.clone_from(&update.column_values);

            entry.size = entry.size.checked_add(update.size).ok_or_else(|| {
                anyhow!("size accumulation overflows i64 for cluster {}", entry.id)
            })?;

            if let Some(score) = update.score {
                entry.score = Some(score);
            }
            if let Some(compared) = compared {
                entry.rule_likeness = Some(compared.clone());
            }
            entry.last_modification_time = Some(now);
            self.put_with_transaction(&entry, txn)?;
        }
        Ok(())
    }

    /// Returns the clusters that satisfy the given conditions.
    ///
    /// All supplied conditions must match. An empty id list matches nothing.
    /// `first_seen_start` includes only `At` times at or after it.
    /// `search` contains text and an optional column number to exclude: it
    /// matches the signature or a `Common` value, ignoring Unicode case.
    /// ASCII digits alone must equal a whole `Common` value; the signature
    /// always uses a substring match. `Median` and `Missing` never match.
    /// Text is used as given; trimming it or removing a suffix such as `/tcp`
    /// is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails, a stored record cannot be decoded,
    /// or the search text exceeds the regex engine's compilation limits.
    // Conditions and cursor parameters are independently optional.
    #[allow(clippy::too_many_arguments)]
    pub fn load_clusters(
        &self,
        model: u32,
        categories: Option<&[i32]>,
        detectors: Option<&[i32]>,
        qualifiers: Option<&[i32]>,
        statuses: Option<&[i32]>,
        ids: Option<&[u32]>,
        first_seen_start: Option<i64>,
        search: Option<(&str, Option<u32>)>,
        after: &Option<(u32, i64)>,
        before: &Option<(u32, i64)>,
        is_first: bool,
        limit: usize,
    ) -> Result<Vec<Cluster>> {
        let search = search
            .map(|(text, column)| ClusterSearch::new(text, column))
            .transpose()?;
        let prefix = model.to_be_bytes();
        let direction = Direction::Forward;
        let iter = self.prefix_iter(direction, None, &prefix);
        let mut clusters = Vec::new();
        for item in iter {
            let cluster = item?;
            // Keep scanning after the limit so malformed records still return errors.
            if clusters.len() >= limit
                || !matches_cluster(
                    &cluster,
                    categories,
                    detectors,
                    qualifiers,
                    statuses,
                    ids,
                    first_seen_start,
                    search.as_ref(),
                )
            {
                continue;
            }
            if let Some((id, size)) = after
                && is_first
                && !(cluster.size < *size || (cluster.id < *id && cluster.size == *size))
            {
                continue;
            }
            if let Some((id, size)) = before
                && !is_first
                && !(cluster.size > *size || (cluster.id > *id && cluster.size == *size))
            {
                continue;
            }
            clusters.push(cluster);
        }
        if is_first {
            clusters.sort_unstable_by_key(|c| (std::cmp::Reverse(c.size), std::cmp::Reverse(c.id)));
        } else {
            clusters.sort_unstable_by_key(|c| (c.size, c.id));
        }
        Ok(clusters)
    }
}

// Compile once per query and share Unicode simple case folding between the
// signature and column values. Escaping preserves literal substring semantics.
struct ClusterSearch<'a> {
    pattern: Regex,
    digits: Option<&'a str>,
    excluded_column: Option<u32>,
}

impl<'a> ClusterSearch<'a> {
    fn new(text: &'a str, excluded_column: Option<u32>) -> Result<Self> {
        let pattern = RegexBuilder::new(&regex::escape(text))
            .case_insensitive(true)
            .build()
            .context("preparing cluster search text")?;
        Ok(Self {
            pattern,
            digits: (!text.is_empty() && text.bytes().all(|c| c.is_ascii_digit())).then_some(text),
            excluded_column,
        })
    }

    fn matches(&self, cluster: &Cluster) -> bool {
        self.pattern.is_match(&cluster.signature)
            || cluster.column_values.iter().any(|column| {
                if Some(column.column) == self.excluded_column {
                    return false;
                }
                let ClusterValue::Common { value, .. } = &column.value else {
                    return false;
                };
                self.digits
                    .map_or_else(|| self.pattern.is_match(value), |text| value == text)
            })
    }
}

// Matches the same independent conditions for both list and count.
#[allow(clippy::too_many_arguments)]
fn matches_cluster(
    cluster: &Cluster,
    categories: Option<&[i32]>,
    detectors: Option<&[i32]>,
    qualifiers: Option<&[i32]>,
    statuses: Option<&[i32]>,
    ids: Option<&[u32]>,
    first_seen_start: Option<i64>,
    search: Option<&ClusterSearch<'_>>,
) -> bool {
    if let Some(categories) = categories
        && !categories.contains(&cluster.category_id)
    {
        return false;
    }
    if let Some(detectors) = detectors
        && !detectors.contains(&cluster.detector_id)
    {
        return false;
    }
    if let Some(qualifiers) = qualifiers
        && !qualifiers.contains(&cluster.qualifier_id)
    {
        return false;
    }
    if let Some(statuses) = statuses
        && !statuses.contains(&cluster.status_id)
    {
        return false;
    }
    if let Some(ids) = ids
        && !ids.contains(&cluster.id)
    {
        return false;
    }
    if let Some(start) = first_seen_start
        && !matches!(cluster.first_seen, ClusterFirstSeen::At(time) if time >= start)
    {
        return false;
    }
    search.is_none_or(|search| search.matches(cluster))
}

#[derive(Deserialize, Serialize)]
struct Value {
    category_id: i32,
    detector_id: i32,
    event_ids: Vec<i64>,
    sensors: Vec<String>,
    labels: Option<Vec<String>>,
    qualifier_id: i32,
    status_id: i32,
    signature: String,
    size: i64,
    score: Option<f64>,
    #[serde(with = "ts_nanoseconds_saturating_option")]
    last_modification_time: Option<Timestamp>,
    rule_likeness: Option<RuleLikeness>,
    first_seen: ClusterFirstSeen,
    column_values: Vec<ClusterColumnValue>,
}

impl ValueTrait for Cluster {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        super::serialize(&Value {
            category_id: self.category_id,
            detector_id: self.detector_id,
            event_ids: self.event_ids.clone(),
            sensors: self.sensors.clone(),
            labels: self.labels.clone(),
            qualifier_id: self.qualifier_id,
            status_id: self.status_id,
            signature: self.signature.clone(),
            size: self.size,
            score: self.score,
            last_modification_time: self.last_modification_time,
            rule_likeness: self.rule_likeness.clone(),
            first_seen: self.first_seen,
            column_values: self.column_values.clone(),
        })
        .expect("serializable")
    }
}
struct Key {
    model_id: u32,
    cluster_id: u32,
}

impl FromKeyValue for Cluster {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let key = Key::from_be_bytes(key)?;

        let value: Value = super::deserialize(value)?;

        Ok(Self {
            model_id: key.model_id,
            id: key.cluster_id,
            category_id: value.category_id,
            detector_id: value.detector_id,
            event_ids: value.event_ids,
            sensors: value.sensors,
            labels: value.labels,
            qualifier_id: value.qualifier_id,
            status_id: value.status_id,
            signature: value.signature,
            size: value.size,
            score: value.score,
            last_modification_time: value.last_modification_time,
            rule_likeness: value.rule_likeness,
            first_seen: value.first_seen,
            column_values: value.column_values,
        })
    }
}

impl UniqueKey for Cluster {
    type AsBytes<'a> = Vec<u8>;

    fn unique_key(&self) -> Vec<u8> {
        Key {
            model_id: self.model_id,
            cluster_id: self.id,
        }
        .to_bytes()
    }
}

impl Key {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let capacity = size_of::<u32>() + size_of::<u32>();

        let mut buf = Vec::with_capacity(capacity);
        buf.extend(self.model_id.to_be_bytes());
        buf.extend(self.cluster_id.to_be_bytes());

        buf
    }

    pub fn from_be_bytes(buf: &[u8]) -> Result<Self> {
        anyhow::ensure!(buf.len() == 8, "invalid Cluster key length: {}", buf.len());
        let (val, rest) = buf.split_at(size_of::<u32>());
        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(val);
        let model_id = u32::from_be_bytes(buf);

        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(rest);
        let cluster_id = u32::from_be_bytes(buf);

        Ok(Self {
            model_id,
            cluster_id,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn malformed_keys_and_cluster_values_return_errors() {
        for len in [0, 7, 9] {
            assert!(Key::from_be_bytes(&vec![0; len]).is_err());
        }
        assert!(Key::from_be_bytes(&[0; 8]).is_ok());
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        table.insert(&make_cluster(1, 1)).unwrap();
        table
            .map
            .put(
                &Key {
                    model_id: 1,
                    cluster_id: 2,
                }
                .to_bytes(),
                &[0; 3],
            )
            .unwrap();
        assert!(
            table
                .count_clusters(1, None, None, None, None, None, None, None)
                .is_err()
        );
        for limit in [0, 1, 10] {
            assert!(
                table
                    .load_clusters(
                        1, None, None, None, None, None, None, None, &None, &None, true, limit
                    )
                    .is_err()
            );
        }
        assert!(
            table
                .count_clusters(1, Some(&[]), None, None, None, None, None, None)
                .is_err()
        );
        assert!(
            table
                .load_clusters(
                    1,
                    Some(&[]),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    &None,
                    &None,
                    true,
                    10
                )
                .is_err()
        );
    }

    use std::{cell::Cell, rc::Rc, sync::Arc};

    use review_protocol::types::NotComparedReason;

    use super::*;
    use crate::Store;
    use crate::event::fixture::{compared, compared_without_candidates};
    use crate::tables::{HookPoint, set_hook};
    use crate::test::{DbGuard, acquire_db_permit};

    #[test]
    fn test_key_bytes_roundtrip() {
        let key = Key {
            model_id: 123,
            cluster_id: 456,
        };
        let bytes = key.to_bytes();
        let decoded = Key::from_be_bytes(&bytes).unwrap();

        assert_eq!(decoded.model_id, 123);
        assert_eq!(decoded.cluster_id, 456);
    }

    #[test]
    fn test_unique_key_matches_key_bytes() {
        let cluster = Cluster {
            model_id: 7,
            id: 99,
            category_id: 2,
            detector_id: 3,
            event_ids: vec![1, 2, 3],
            sensors: vec!["s1".to_string(), "s2".to_string()],
            labels: Some(vec!["a".to_string(), "b".to_string()]),
            qualifier_id: 5,
            status_id: 6,
            signature: "sig".to_string(),
            size: 42,
            score: Some(0.75),
            last_modification_time: None,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        };

        let unique = cluster.unique_key();
        let expected = Key {
            model_id: cluster.model_id,
            cluster_id: cluster.id,
        }
        .to_bytes();

        assert_eq!(unique, expected);
    }

    #[test]
    fn test_value_and_from_key_value_roundtrip() -> anyhow::Result<()> {
        // Create a cluster with None last_modification_time to make equality simple.
        let original = Cluster {
            model_id: 1,
            id: 2,
            category_id: 10,
            detector_id: 20,
            event_ids: vec![1001, 1002],
            sensors: vec!["src1".into(), "src2".into()],
            labels: None,
            qualifier_id: 3,
            status_id: 4,
            signature: "abcdef".into(),
            size: 1234,
            score: Some(9.87),
            last_modification_time: None,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        };

        // Serialize key + value (value uses Cluster::value via ValueTrait impl).
        let key_bytes = Key {
            model_id: original.model_id,
            cluster_id: original.id,
        }
        .to_bytes();

        let value_bytes = original.value();

        // Now deserialize using FromKeyValue::from_key_value
        let decoded = Cluster::from_key_value(&key_bytes, &value_bytes)?;

        // They should be equal
        assert_eq!(decoded.model_id, original.model_id);
        assert_eq!(decoded.id, original.id);
        assert_eq!(decoded.category_id, original.category_id);
        assert_eq!(decoded.detector_id, original.detector_id);
        assert_eq!(decoded.event_ids, original.event_ids);
        assert_eq!(decoded.sensors, original.sensors);
        assert_eq!(decoded.labels, original.labels);
        assert_eq!(decoded.qualifier_id, original.qualifier_id);
        assert_eq!(decoded.status_id, original.status_id);
        assert_eq!(decoded.signature, original.signature);
        assert_eq!(decoded.size, original.size);
        assert_eq!(decoded.score, original.score);
        assert_eq!(
            decoded.last_modification_time,
            original.last_modification_time
        );

        Ok(())
    }

    #[test]
    fn test_value_with_last_modification_time_roundtrip() -> anyhow::Result<()> {
        // Verify last_modification_time serializes & deserializes correctly too.
        let ts = Some(crate::test::from_second(1_600_000_000, 0));
        let original = Cluster {
            model_id: 11,
            id: 22,
            category_id: 33,
            detector_id: 44,
            event_ids: vec![9],
            sensors: vec!["x".into()],
            labels: Some(vec!["lbl".into()]),
            qualifier_id: 55,
            status_id: 66,
            signature: "sig2".into(),
            size: 777,
            score: None,
            last_modification_time: ts,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        };

        let key_bytes = Key {
            model_id: original.model_id,
            cluster_id: original.id,
        }
        .to_bytes();
        let value_bytes = original.value();
        let decoded = Cluster::from_key_value(&key_bytes, &value_bytes)?;

        assert_eq!(decoded.last_modification_time, ts);
        assert_eq!(decoded, original);
        Ok(())
    }

    #[test]
    fn test_insert_and_count_clusters() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();

        // Insert 3 clusters
        let c1 = make_cluster(1, 1);
        let c2 = make_cluster(1, 2);
        let c3 = make_cluster(1, 3);
        table.insert(&c1).unwrap();
        table.insert(&c2).unwrap();
        table.insert(&c3).unwrap();

        // Count all clusters for model 1
        let count = table
            .count_clusters(1, None, None, None, None, None, None, None)
            .unwrap();
        assert_eq!(count, 3);

        // Count with a filter that excludes everything
        let count = table
            .count_clusters(1, Some(&[99]), None, None, None, None, None, None)
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_update_cluster_fields() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();

        let mut c1 = make_cluster(1, 42);
        c1.category_id = 10;
        table.insert(&c1).unwrap();

        for (model_id, id) in [(1, 43), (2, 42)] {
            let error = table
                .update_cluster(model_id, id, Some(20), None, None)
                .unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&crate::EntryError::NotFound));
            assert_eq!(
                error.to_string(),
                format!("cluster with model_id {model_id} and id {id} not found")
            );
            assert_eq!(
                table
                    .count_clusters(model_id, None, None, None, None, None, None, None)
                    .unwrap(),
                usize::from(model_id == 1)
            );
        }

        // Update cluster’s category, qualifier, and status
        table
            .update_cluster(1, 42, Some(20), Some(30), Some(40))
            .unwrap();

        let loaded = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 10,
            )
            .unwrap();
        assert_eq!(loaded.len(), 1);
        let updated = &loaded[0];
        assert_eq!(updated.category_id, 20);
        assert_eq!(updated.qualifier_id, 30);
        assert_eq!(updated.status_id, 40);
        assert!(updated.last_modification_time.is_some());
    }

    #[test]
    fn test_update_clusters_insert_and_merge() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();

        // Case 1: cluster doesn’t exist → should insert
        let req = crate::UpdateClusterRequest {
            cluster_id: 7,
            detector_id: 77,
            event_ids: vec![(123, "sX".into()), (456, "sY".into())],
            labels: Some(vec!["lbl".into()]),
            status_id: 5,
            signature: "new-sig".into(),
            size: 10,
            score: Some(0.5),
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        };
        table.update_clusters(&[req], 1, 2).unwrap();

        let inserted = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 10,
            )
            .unwrap();
        assert_eq!(inserted.len(), 1);
        assert_eq!(inserted[0].id, 7);
        assert_eq!(inserted[0].detector_id, 77);
        assert_eq!(inserted[0].event_ids.len(), 2);

        // Case 2: updating same cluster → should merge event_ids/sensors
        let req2 = crate::UpdateClusterRequest {
            cluster_id: 7,
            detector_id: 77,
            event_ids: vec![(123, "sX".into()), (999, "sZ".into())], // 123 is dup
            labels: None,
            status_id: 9,
            signature: "merged-sig".into(),
            size: 5,
            score: None,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        };
        table.update_clusters(&[req2], 1, 1).unwrap();

        let merged = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 10,
            )
            .unwrap();
        assert_eq!(merged.len(), 1);
        let c = &merged[0];
        assert_eq!(c.status_id, 9);
        assert_eq!(c.event_ids, vec![999]);
        assert!(c.sensors.contains(&"sZ".to_string()));
        assert_eq!(c.size, 15); // 10 + 5
        assert_eq!(c.signature, "merged-sig");
    }

    fn stored_likeness(table: &Table<'_, Cluster>, id: u32) -> Option<RuleLikeness> {
        let clusters = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 10,
            )
            .unwrap();
        let cluster = clusters.into_iter().find(|cluster| cluster.id == id);
        cluster.unwrap().rule_likeness
    }

    #[test]
    fn only_a_compared_update_replaces_the_rule_likeness() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let not_compared = Some(RuleLikeness::NotCompared {
            reason: NotComparedReason::Disabled,
        });
        let full = Some(compared());
        // An empty result replaces a full one as a whole.
        let empty = Some(compared_without_candidates());
        let update = |id, rule_likeness: &Option<RuleLikeness>| {
            let request = crate::UpdateClusterRequest {
                cluster_id: id,
                detector_id: 77,
                event_ids: vec![(1, "sensor".into())],
                labels: None,
                status_id: 5,
                signature: "signature".into(),
                size: 1,
                score: None,
                rule_likeness: rule_likeness.clone(),
                first_seen: ClusterFirstSeen::Unknown,
                column_values: Vec::new(),
            };
            table.update_clusters(&[request], 1, 2).unwrap();
            stored_likeness(&table, id)
        };

        for (id, first) in (1..).zip([&None, &not_compared]) {
            assert_eq!(update(id, first), None);
            assert_eq!(update(id, &not_compared), None);
            assert_eq!(update(id, &None), None);
            assert_eq!(update(id, &full), full);
        }
        assert_eq!(update(3, &full), full);
        assert_eq!(update(3, &None), full);
        assert_eq!(update(3, &not_compared), full);
        table.update_cluster(1, 3, Some(2), None, Some(3)).unwrap();
        assert_eq!(stored_likeness(&table, 3), full);
        assert_eq!(update(3, &empty), empty);
        assert_eq!(update(3, &not_compared), empty);
        assert_eq!(update(3, &full), full);
        assert_eq!(stored_likeness(&table, 1), full);
    }

    /// An engine's update committed between the read and the commit of an
    /// analyst's change is kept, and so is the analyst's change.
    #[test]
    fn an_analysts_change_keeps_a_concurrent_update() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let full = Some(compared());
        let empty = Some(compared_without_candidates());

        for (id, before, after) in [(1, &None, &full), (2, &full, &empty)] {
            let mut cluster = make_cluster(1, id);
            cluster.rule_likeness.clone_from(before);
            table.insert(&cluster).unwrap();

            let request = crate::UpdateClusterRequest {
                cluster_id: id,
                detector_id: 1,
                event_ids: vec![(30, "s2".into())],
                labels: None,
                status_id: 5,
                signature: "concurrent".into(),
                size: 7,
                score: None,
                rule_likeness: after.clone(),
                first_seen: ClusterFirstSeen::Unknown,
                column_values: Vec::new(),
            };
            let ran = Rc::new(Cell::new(false));
            let hook_ran = Rc::clone(&ran);
            set_hook(HookPoint::EntryCommit, move |db| {
                let table = Table::<Cluster>::open(db).unwrap();
                table.update_clusters(&[request], 1, 10).unwrap();
                hook_ran.set(true);
            });
            table
                .update_cluster(1, id, Some(20), Some(30), None)
                .unwrap();
            assert!(ran.get());

            let clusters = table
                .load_clusters(
                    1, None, None, None, None, None, None, None, &None, &None, true, 10,
                )
                .unwrap();
            let stored = clusters.iter().find(|cluster| cluster.id == id).unwrap();
            assert_eq!(&stored.rule_likeness, after);
            assert_eq!(stored.size, 107);
            assert_eq!(stored.signature, "concurrent");
            assert_eq!(stored.status_id, 5);
            assert_eq!(stored.category_id, 20);
            assert_eq!(stored.qualifier_id, 30);
        }
    }

    /// A cluster removed between the read and the commit of an analyst's
    /// change is not stored again.
    #[test]
    fn an_analysts_change_does_not_restore_a_removed_cluster() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let cluster = make_cluster(1, 1);
        table.insert(&cluster).unwrap();

        set_hook(HookPoint::EntryCommit, move |db| {
            let table = Table::<Cluster>::open(db).unwrap();
            table.map.delete(&cluster.unique_key()).unwrap();
        });
        let error = table
            .update_cluster(1, 1, Some(20), None, None)
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&crate::EntryError::NotFound));
        assert_eq!(
            table
                .count_clusters(1, None, None, None, None, None, None, None)
                .unwrap(),
            0
        );
    }

    /// Rule likeness precedes the new creation fields in the stored form.
    #[test]
    fn the_rule_likeness_precedes_the_creation_values() {
        let mut cluster = fixture_cluster(None);
        cluster.rule_likeness = Some(compared());
        let without = FIXTURE_OPTION_TIMESTAMP_NONE
            .strip_suffix(&[0, 2, 0])
            .unwrap();
        let likeness = super::super::serialize(&Some(compared())).unwrap();
        assert_eq!(cluster.value(), [without, &likeness, &[2, 0]].concat());
        assert_eq!(
            Cluster::from_key_value(&fixture_key_bytes(), &cluster.value()).unwrap(),
            cluster
        );
        // Earlier forms, with or without a rule likeness, are not read.
        for old in [[without, &[0]].concat(), [without, &likeness].concat()] {
            assert!(Cluster::from_key_value(&fixture_key_bytes(), &old).is_err());
        }
    }

    #[test]
    fn test_update_clusters_size_overflow_is_atomic() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let normal = make_cluster(1, 1);
        let mut full = make_cluster(1, 2);
        full.size = i64::MAX;
        table.insert(&normal).unwrap();
        table.insert(&full).unwrap();

        let updates = [normal.id, full.id]
            .into_iter()
            .map(|cluster_id| crate::UpdateClusterRequest {
                cluster_id,
                detector_id: 77,
                event_ids: vec![(999, "new-sensor".into())],
                labels: Some(vec!["new-label".into()]),
                status_id: 9,
                signature: "new-signature".into(),
                size: 1,
                score: Some(0.5),
                rule_likeness: None,
                first_seen: ClusterFirstSeen::Unknown,
                column_values: Vec::new(),
            })
            .collect::<Vec<_>>();
        assert!(table.update_clusters(&updates, 1, 2).is_err());

        let mut stored = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 10,
            )
            .unwrap();
        stored.sort_unstable_by_key(|cluster| cluster.id);
        assert_eq!(stored, vec![normal, full]);
    }

    #[test]
    fn test_load_clusters_pagination() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();

        for i in 0..5 {
            let mut c = make_cluster(1, i);
            c.size = i64::from(i * 10);
            table.insert(&c).unwrap();
        }

        // Load with limit
        let loaded = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &None, &None, true, 3,
            )
            .unwrap();
        assert_eq!(loaded.len(), 3);

        // Pagination using `after` (simulate cursor)
        let after = Some((2, 20)); // after cluster id=2 size=20
        let next = table
            .load_clusters(
                1, None, None, None, None, None, None, None, &after, &None, true, 10,
            )
            .unwrap();
        for c in next {
            assert!(c.size < 20 || (c.id < 2 && c.size == 20));
        }
    }

    fn make_cluster(model_id: u32, cluster_id: u32) -> Cluster {
        Cluster {
            model_id,
            id: cluster_id,
            category_id: 1,
            detector_id: 1,
            event_ids: vec![10, 20],
            sensors: vec!["s1".into()],
            labels: Some(vec!["l1".into()]),
            qualifier_id: 1,
            status_id: 1,
            signature: format!("sig-{cluster_id}"),
            size: 100,
            score: Some(1.0),
            last_modification_time: None,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        }
    }

    fn common(column: u32, value: &str) -> ClusterColumnValue {
        ClusterColumnValue {
            column,
            value: ClusterValue::Common {
                value: value.to_owned(),
                uniform: false,
            },
        }
    }

    #[test]
    fn creation_values_roundtrip_and_have_fixed_bytes() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let values = vec![
            common(0, ""),
            ClusterColumnValue {
                column: 1,
                value: ClusterValue::Median(1.5),
            },
            ClusterColumnValue {
                column: 2,
                value: ClusterValue::Missing,
            },
        ];
        // Three columns: Common("", false), Median(1.5), Missing.
        let column_bytes = [3, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 248, 63, 2, 2];
        for (id, (first_seen, bytes)) in (1..).zip([
            (ClusterFirstSeen::Training, vec![0]),
            (ClusterFirstSeen::At(-3), vec![1, 5]),
            (ClusterFirstSeen::Unknown, vec![2]),
        ]) {
            for column_values in [
                Vec::new(),
                values.clone(),
                vec![ClusterColumnValue {
                    column: u32::MAX,
                    value: ClusterValue::Common {
                        value: String::new(),
                        uniform: true,
                    },
                }],
            ] {
                let mut cluster = fixture_cluster(None);
                cluster.first_seen = first_seen;
                cluster.column_values = column_values;
                let prefix = FIXTURE_OPTION_TIMESTAMP_NONE.strip_suffix(&[2, 0]).unwrap();
                if cluster.column_values == values {
                    assert_eq!(cluster.value(), [prefix, &bytes, &column_bytes].concat());
                }
                cluster.id = id;
                table.put(&cluster).unwrap();
                let stored = table
                    .load_clusters(
                        1,
                        None,
                        None,
                        None,
                        None,
                        Some(&[id]),
                        None,
                        None,
                        &None,
                        &None,
                        true,
                        usize::MAX,
                    )
                    .unwrap();
                assert_eq!(stored.as_slice(), std::slice::from_ref(&cluster));
                assert_eq!(
                    Cluster::from_key_value(&cluster.unique_key(), &cluster.value()).unwrap(),
                    cluster
                );
            }
        }
    }

    // Reuse one dataset for condition, count and cursor cases.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn new_conditions_share_list_count_and_cursor_semantics() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        for (id, first_seen, signature, values) in [
            (
                1,
                ClusterFirstSeen::Training,
                "",
                vec![common(0, "443"), common(1, "6"), common(2, "ÉCOLE/tcp")],
            ),
            (
                2,
                ClusterFirstSeen::At(99),
                "sig8443",
                vec![common(0, "8443")],
            ),
            (
                3,
                ClusterFirstSeen::At(100),
                "",
                vec![common(0, "8443"), common(1, "6"), common(2, "école")],
            ),
            (4, ClusterFirstSeen::At(101), "prefix443suffix", vec![]),
            (
                5,
                ClusterFirstSeen::Unknown,
                "",
                vec![
                    ClusterColumnValue {
                        column: 0,
                        value: ClusterValue::Median(443.0),
                    },
                    ClusterColumnValue {
                        column: 1,
                        value: ClusterValue::Missing,
                    },
                ],
            ),
            (6, ClusterFirstSeen::Unknown, "", vec![]),
        ] {
            let mut cluster = make_cluster(1, id);
            cluster.first_seen = first_seen;
            cluster.signature = signature.into();
            cluster.column_values = values;
            table.insert(&cluster).unwrap();
        }
        let check = |ids: Option<&[u32]>,
                     start: Option<i64>,
                     search: Option<(&str, Option<u32>)>,
                     category: Option<i32>,
                     expected: &[u32]| {
            let categories = category.map(|category| [category]);
            let categories = categories.as_ref().map(<[_; 1]>::as_slice);
            let clusters = table
                .load_clusters(
                    1,
                    categories,
                    None,
                    None,
                    None,
                    ids,
                    start,
                    search,
                    &None,
                    &None,
                    true,
                    usize::MAX,
                )
                .unwrap();
            assert_eq!(clusters.iter().map(|c| c.id).collect::<Vec<_>>(), expected);
            assert_eq!(
                table
                    .count_clusters(1, categories, None, None, None, ids, start, search)
                    .unwrap(),
                clusters.len()
            );
        };
        check(None, None, None, None, &[6, 5, 4, 3, 2, 1]);
        check(Some(&[1, 3]), None, None, None, &[3, 1]);
        check(Some(&[]), None, None, None, &[]);
        check(Some(&[999]), None, None, None, &[]);
        check(None, Some(99), None, None, &[4, 3, 2]);
        check(None, Some(100), None, None, &[4, 3]);
        check(None, Some(101), None, None, &[4]);
        check(None, Some(102), None, None, &[]);
        for (text, excluded, expected) in [
            ("443", None, vec![4, 2, 1]),
            ("443", Some(0), vec![4, 2]),
            ("6", None, vec![3, 1]),
            ("6", Some(1), vec![]),
            ("CoL", None, vec![3, 1]),
            ("ÉCO", None, vec![3, 1]),
            ("éco", None, vec![3, 1]),
            ("éco", Some(2), vec![]),
            ("école/tcp", None, vec![1]),
            (" école", None, vec![]),
            ("", None, vec![6, 5, 4, 3, 2, 1]),
        ] {
            check(None, None, Some((text, excluded)), None, &expected);
        }
        check(
            Some(&[2, 3, 4]),
            Some(100),
            Some(("443", None)),
            Some(1),
            &[4],
        );
        check(
            Some(&[2, 3, 4]),
            Some(100),
            Some(("443", None)),
            Some(9),
            &[],
        );
        let forward = table
            .load_clusters(
                1,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(("443", None)),
                &Some((4, 100)),
                &None,
                true,
                usize::MAX,
            )
            .unwrap();
        assert_eq!(forward.iter().map(|c| c.id).collect::<Vec<_>>(), [2, 1]);
        let backward = table
            .load_clusters(
                1,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(("443", None)),
                &None,
                &Some((1, 100)),
                false,
                usize::MAX,
            )
            .unwrap();
        assert_eq!(backward.iter().map(|c| c.id).collect::<Vec<_>>(), [2, 4]);
    }

    #[test]
    fn unicode_sigma_search_matches_signature_and_common_values() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        let mut signature = make_cluster(1, 1);
        signature.signature = "ς".into();
        table.insert(&signature).unwrap();
        let mut column = make_cluster(1, 2);
        column.signature.clear();
        column.column_values = vec![common(0, "ς")];
        table.insert(&column).unwrap();

        // Final sigma is a lowercase form of capital sigma, just like σ.
        for text in ["Σ", "σ", "ς"] {
            let loaded = table
                .load_clusters(
                    1,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some((text, None)),
                    &None,
                    &None,
                    true,
                    usize::MAX,
                )
                .unwrap();
            let count = table
                .count_clusters(1, None, None, None, None, None, None, Some((text, None)))
                .unwrap();
            assert_eq!(count, 2, "searching for {text:?}");
            assert_eq!(
                loaded.iter().map(|cluster| cluster.id).collect::<Vec<_>>(),
                [2, 1],
                "searching for {text:?}"
            );
        }
    }

    #[test]
    fn oversized_search_returns_errors_from_list_and_count() {
        let (_permit, store) = setup_store();
        let table = store.cluster_map();
        // Unicode case alternatives exceed the regex engine's default size
        // limit; both query APIs must return the compilation error.
        let text = "Σ".repeat(100_000);
        let search = Some((text.as_str(), None));
        for result in [
            table
                .load_clusters(
                    1,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    search,
                    &None,
                    &None,
                    true,
                    usize::MAX,
                )
                .map(|clusters| clusters.len()),
            table.count_clusters(1, None, None, None, None, None, None, search),
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("preparing cluster search text")
            );
        }
    }

    #[test]
    fn cluster_search_folds_unicode_and_keeps_text_literal() {
        for (value, text, expected) in [
            ("ς", "Σ", true),
            ("Σ", "ς", true),
            ("σ", "ς", true),
            ("ſ", "S", true),
            ("S", "ſ", true),
            ("\u{212A}", "k", true),
            ("prefix[ÉCOLE].*suffix", "[école].*", true),
            ("prefixÉCOLEsuffix", "[école].*", false),
            ("anything", ".*", false),
            ("two\nlines", "two\nlines", true),
        ] {
            let search = ClusterSearch::new(text, None).unwrap();
            let mut cluster = make_cluster(1, 1);
            cluster.signature = value.into();
            assert_eq!(search.matches(&cluster), expected, "signature: {text:?}");
            cluster.signature.clear();
            cluster.column_values = vec![common(0, value)];
            assert_eq!(search.matches(&cluster), expected, "column: {text:?}");
            assert!(!ClusterSearch::new(text, Some(0)).unwrap().matches(&cluster));
        }
    }

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    const FIXTURE_MODEL_ID: u32 = 1;
    const FIXTURE_CLUSTER_ID: u32 = 2;

    // The bytes of the production `Cluster::value()` path for `fixture_cluster`
    // below, with `last_modification_time` as optional varint Unix-epoch
    // nanoseconds, absent `rule_likeness`, Unknown first-seen and no column
    // values. Embedded as literals so these tests fail if the serializer changes.
    const FIXTURE_OPTION_TIMESTAMP_SOME: &[u8] = &[
        0x14, 0x28, 0x02, 0xfb, 0xd2, 0x07, 0xfb, 0xd4, 0x07, 0x02, 0x04, 0x73, 0x72, 0x63, 0x31,
        0x04, 0x73, 0x72, 0x63, 0x32, 0x00, 0x06, 0x08, 0x06, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0xfb, 0xa4, 0x09, 0x01, 0x3d, 0x0a, 0xd7, 0xa3, 0x70, 0xbd, 0x23, 0x40, 0x01, 0xfd, 0x2a,
        0x5a, 0xa2, 0x45, 0x7e, 0x24, 0x6b, 0x1a, 0x00, 0x02, 0x00,
    ];

    const FIXTURE_OPTION_TIMESTAMP_NONE: &[u8] = &[
        0x14, 0x28, 0x02, 0xfb, 0xd2, 0x07, 0xfb, 0xd4, 0x07, 0x02, 0x04, 0x73, 0x72, 0x63, 0x31,
        0x04, 0x73, 0x72, 0x63, 0x32, 0x00, 0x06, 0x08, 0x06, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0xfb, 0xa4, 0x09, 0x01, 0x3d, 0x0a, 0xd7, 0xa3, 0x70, 0xbd, 0x23, 0x40, 0x00, 0x00, 0x02,
        0x00,
    ];

    // The `bincode::DefaultOptions` serialization of `fixture_cluster` below.
    // Pins the public `Cluster` serde payload, which includes `model_id` and
    // `id` absent from the stored `Value` bytes, and writes
    // `last_modification_time` as jiff's default serde string.
    const PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_SOME: &[u8] = &[
        0x01, 0x02, 0x14, 0x28, 0x02, 0xfb, 0xd2, 0x07, 0xfb, 0xd4, 0x07, 0x02, 0x04, 0x73, 0x72,
        0x63, 0x31, 0x04, 0x73, 0x72, 0x63, 0x32, 0x00, 0x06, 0x08, 0x06, 0x61, 0x62, 0x63, 0x64,
        0x65, 0x66, 0xfb, 0xa4, 0x09, 0x01, 0x3d, 0x0a, 0xd7, 0xa3, 0x70, 0xbd, 0x23, 0x40, 0x01,
        0x1e, 0x32, 0x30, 0x30, 0x30, 0x2d, 0x30, 0x32, 0x2d, 0x32, 0x39, 0x54, 0x31, 0x32, 0x3a,
        0x33, 0x34, 0x3a, 0x35, 0x36, 0x2e, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
        0x5a, 0x00, 0x02, 0x00,
    ];

    const PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_NONE: &[u8] = &[
        0x01, 0x02, 0x14, 0x28, 0x02, 0xfb, 0xd2, 0x07, 0xfb, 0xd4, 0x07, 0x02, 0x04, 0x73, 0x72,
        0x63, 0x31, 0x04, 0x73, 0x72, 0x63, 0x32, 0x00, 0x06, 0x08, 0x06, 0x61, 0x62, 0x63, 0x64,
        0x65, 0x66, 0xfb, 0xa4, 0x09, 0x01, 0x3d, 0x0a, 0xd7, 0xa3, 0x70, 0xbd, 0x23, 0x40, 0x00,
        0x00, 0x02, 0x00,
    ];

    /// Returns a leap-day timestamp with full nanosecond precision to pin
    /// the serialized cluster values.
    fn fixture_timestamp() -> jiff::Timestamp {
        crate::test::from_second(951_827_696, 123_456_789)
    }

    fn fixture_cluster(last_modification_time: Option<jiff::Timestamp>) -> Cluster {
        Cluster {
            model_id: FIXTURE_MODEL_ID,
            id: FIXTURE_CLUSTER_ID,
            category_id: 10,
            detector_id: 20,
            event_ids: vec![1001, 1002],
            sensors: vec!["src1".into(), "src2".into()],
            labels: None,
            qualifier_id: 3,
            status_id: 4,
            signature: "abcdef".into(),
            size: 1234,
            score: Some(9.87),
            last_modification_time,
            rule_likeness: None,
            first_seen: ClusterFirstSeen::Unknown,
            column_values: Vec::new(),
        }
    }

    fn fixture_key_bytes() -> Vec<u8> {
        Key {
            model_id: FIXTURE_MODEL_ID,
            cluster_id: FIXTURE_CLUSTER_ID,
        }
        .to_bytes()
    }

    fn serialize_public_cluster(cluster: &Cluster) -> Vec<u8> {
        use bincode::Options;

        bincode::DefaultOptions::new()
            .serialize(cluster)
            .expect("serializable")
    }

    fn deserialize_public_cluster(bytes: &[u8]) -> Cluster {
        use bincode::Options;

        bincode::DefaultOptions::new()
            .deserialize(bytes)
            .expect("fixture bytes must deserialize as public Cluster")
    }

    #[test]
    fn test_cluster_literal_fixture_option_timestamp_some() -> anyhow::Result<()> {
        let key_bytes = fixture_key_bytes();
        let decoded = Cluster::from_key_value(&key_bytes, FIXTURE_OPTION_TIMESTAMP_SOME)?;
        let expected = fixture_cluster(Some(fixture_timestamp()));

        assert_eq!(decoded, expected);
        assert_eq!(expected.value(), FIXTURE_OPTION_TIMESTAMP_SOME);

        Ok(())
    }

    #[test]
    fn test_cluster_literal_fixture_option_timestamp_none() -> anyhow::Result<()> {
        let key_bytes = fixture_key_bytes();
        let decoded = Cluster::from_key_value(&key_bytes, FIXTURE_OPTION_TIMESTAMP_NONE)?;
        let expected = fixture_cluster(None);

        assert_eq!(decoded, expected);
        assert_eq!(expected.value(), FIXTURE_OPTION_TIMESTAMP_NONE);

        Ok(())
    }

    #[test]
    fn test_cluster_public_serde_literal_fixture_option_timestamp_some() {
        let decoded = deserialize_public_cluster(PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_SOME);
        let expected = fixture_cluster(Some(fixture_timestamp()));

        assert_eq!(decoded, expected);
        assert_eq!(
            serialize_public_cluster(&expected),
            PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_SOME
        );
    }

    #[test]
    fn test_cluster_public_serde_literal_fixture_option_timestamp_none() {
        let decoded = deserialize_public_cluster(PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_NONE);
        let expected = fixture_cluster(None);

        assert_eq!(decoded, expected);
        assert_eq!(
            serialize_public_cluster(&expected),
            PUBLIC_SERDE_FIXTURE_OPTION_TIMESTAMP_NONE
        );
    }
}
