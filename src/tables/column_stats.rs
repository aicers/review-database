use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use jiff::Timestamp;
use num_traits::{FromPrimitive, ToPrimitive};
use rocksdb::{Direction, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};
use structured::{Description, Element, NLargestCount};

use crate::tables::TableIter;
use crate::types::FromKeyValue;
use crate::{ElementCount, Map, Statistics, Table, TopElementCountsByColumn};
use crate::{Iterable, UniqueKey, tables::Value as ValueTrait};

#[cfg(test)]
type PurgeHook = Box<dyn FnOnce(&OptimisticTransactionDB, &rocksdb::ColumnFamily)>;
#[cfg(test)]
thread_local! {
    static PURGE_HOOK: std::cell::RefCell<Option<PurgeHook>> = const { std::cell::RefCell::new(None) };
}

const DEFAULT_NUMBER_OF_COLUMN: u32 = 30;
const DEFAULT_PORTION_OF_TOP_N: f64 = 1.0;

#[derive(Deserialize)]
pub struct TopColumnsOfCluster {
    pub cluster_id: u32,
    pub columns: Vec<TopElementCountsByColumn>,
}

#[derive(Deserialize)]
pub struct TopMultimaps {
    pub n_index: usize,
    pub selected: Vec<TopColumnsOfCluster>,
}

impl<'d> Table<'d, ColumnStats> {
    /// Opens the `column_stats` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::COLUMN_STATS).map(Table::new)
    }

    /// Retrieves a `TableIter` for the `ColumnStats` entries matching the given parameters.
    #[must_use]
    pub fn get(&self, batch_ts: i64, model_id: u32, cluster_id: u32) -> TableIter<'_, ColumnStats> {
        let key = Key {
            model_id,
            cluster_id,
            batch_ts,
            column_index: 0,
        };
        let prefix = key.to_bytes();
        self.prefix_iter(
            Direction::Forward,
            None,
            &prefix[..prefix.len() - size_of::<u32>()],
        )
    }

    /// # Errors
    ///
    /// Returns an error if the `entry` key is invalid or the database operation fails.
    pub fn remove(&self, entry: &ColumnStats) -> Result<()> {
        self.map.delete(&entry.unique_key())
    }

    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn remove_by_model(&self, model_id: u32) -> Result<()> {
        let prefix = model_id.to_be_bytes();
        let mut options = rocksdb::ReadOptions::default();
        options.set_iterate_range(rocksdb::PrefixRange(&prefix));
        let iter = self
            .map
            .db
            .iterator_cf_opt(self.map.cf, options, rocksdb::IteratorMode::Start);
        for item in iter {
            let (key, _) = item?;
            self.map.delete(&key)?;
        }
        Ok(())
    }

    /// Removes all column statistics with `batch_ts` strictly before the
    /// given `cutoff` timestamp.
    ///
    /// Deletions are committed in bounded batches so that memory usage and
    /// per-transaction size stay constant regardless of how many expired
    /// entries exist.
    ///
    /// Returns the number of entries removed.
    ///
    /// # Errors
    ///
    /// Returns an error if the cutoff is outside the i64 nanosecond range,
    /// iteration fails to decode a key, or a database operation fails.
    pub fn remove_older_than(&self, cutoff: Timestamp) -> Result<usize> {
        const BATCH_SIZE: usize = 1024;

        let cutoff_ts = to_nanos(cutoff)?;
        let mut total = 0;
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(BATCH_SIZE);

        for result in self
            .map
            .db
            .iterator_cf(self.map.cf, rocksdb::IteratorMode::Start)
        {
            let (key, _) = result?;
            if key.is_empty() {
                continue;
            }
            let decoded = Key::from_be_bytes(&key)?;
            if decoded.batch_ts < cutoff_ts {
                batch.push(key.into_vec());
                if batch.len() >= BATCH_SIZE {
                    total += self.delete_keys_in_transaction(&batch)?;
                    batch.clear();
                }
            }
        }

        if !batch.is_empty() {
            total += self.delete_keys_in_transaction(&batch)?;
        }

        Ok(total)
    }

    fn delete_keys_in_transaction(&self, keys: &[Vec<u8>]) -> Result<usize> {
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            let mut removed = 0;
            for key in keys {
                if txn
                    .get_for_update_cf(self.map.cf, key, crate::EXCLUSIVE)?
                    .is_some()
                {
                    self.delete_with_transaction(key, &txn)?;
                    removed += 1;
                }
            }
            #[cfg(test)]
            PURGE_HOOK.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook(self.map.db, self.map.cf);
                }
            });
            txn.commit()?;
            Ok(removed)
        })
    }

    /// Returns the column statistics for the given cluster and time.
    ///
    /// # Errors
    ///
    /// Returns an error if a requested time is outside the i64 nanosecond range, or if
    /// the database operation fails.
    pub fn get_column_statistics(
        &self,
        model: u32,
        cluster: u32,
        time: Vec<Timestamp>,
    ) -> Result<Vec<Statistics>> {
        if time.is_empty() {
            let mut prefix = model.to_be_bytes().to_vec();
            prefix.extend(cluster.to_be_bytes());

            return self
                .prefix_iter(Direction::Forward, None, &prefix)
                .map(|result| {
                    let column_stats = result?;
                    Ok(Statistics {
                        batch_ts: from_nanos(column_stats.batch_ts)?,
                        column_index: i32::try_from(column_stats.column_index)?,
                        column_stats: structured::ColumnStatistics {
                            description: column_stats.description,
                            n_largest_count: column_stats.n_largest_count,
                        },
                    })
                })
                .collect();
        }
        // Validate all requested times before reading any database entries so
        // timestamp errors retain precedence over database errors.
        for &t in &time {
            to_nanos(t)?;
        }
        let mut statistics = Vec::new();
        for t in time {
            for result in self.get(to_nanos(t)?, model, cluster) {
                let column_stats = result?;
                statistics.push(Statistics {
                    batch_ts: from_nanos(column_stats.batch_ts)?,
                    column_index: i32::try_from(column_stats.column_index)?,
                    column_stats: structured::ColumnStatistics {
                        description: column_stats.description,
                        n_largest_count: column_stats.n_largest_count,
                    },
                });
            }
        }
        Ok(statistics)
    }

    /// Inserts column statistics into the database.
    ///
    /// A row already stored under the same model, cluster, batch timestamp
    /// and column index is overwritten, so repeating an identical call
    /// succeeds and leaves the rows as the first call did.
    ///
    /// # Differences from Postgres version
    /// This function expects `cluster_id` as a `u32`, not a `String`.
    /// Conversion must be handled before calling.
    ///
    /// # Errors
    /// Returns an error if the batch timestamp is outside the i64 nanosecond range, or if
    /// the database operation fails.
    pub fn insert_column_statistics(
        &self,
        stats: Vec<(u32, Vec<structured::ColumnStatistics>)>,
        model_id: u32,
        batch_ts: Timestamp,
    ) -> Result<()> {
        let batch_ts = to_nanos(batch_ts)?;
        for (cluster_id, columns) in stats {
            let mut key = Key {
                cluster_id,
                batch_ts,
                column_index: 0,
                model_id,
            };
            for (column_index, col) in columns.into_iter().enumerate() {
                key.column_index = u32::try_from(column_index)?;

                let value = Value {
                    description: col.description,
                    n_largest_count: col.n_largest_count,
                };
                self.map.put(&key.to_bytes(), &super::serialize(&value)?)?;
            }
        }

        Ok(())
    }

    /// Gets the top N multimaps of a model.
    /// `cluster_ids`: retrieved by `load_cluster_ids(model_id)`
    ///     limited by `get_limited_cluster_ids(..portion_of_clusters..)`
    /// `column_1`: the `CsvColumnExtra::column_1` value of the model,
    ///     default to `vec![]`.
    /// `column_n`: the `CsvColumnExtra::column_n` value of the model,
    ///     default to `vec![]`.
    ///
    /// # Panics
    ///
    /// Panics if a selected index in `column_1` or `column_n` cannot fit in `u32`,
    /// or a returned column index cannot fit in `usize`.
    ///
    /// # Errors
    ///
    /// Returns an error if the supplied time is outside the `i64` nanosecond
    /// range, a database operation fails, or a stored count cannot fit in `i64`.
    pub fn get_top_multimaps_of_model(
        &self,
        model_id: u32,
        cluster_ids: Vec<u32>,
        (column_1, column_n): (&[bool], &[bool]),
        number_of_top_n: usize,
        min_top_n_of_1_to_n: usize,
        time: Option<Timestamp>,
    ) -> Result<Vec<TopMultimaps>> {
        let time = time.map(to_nanos).transpose()?;
        let column_1: HashSet<_> = get_selected_column_index(column_1).into_iter().collect();
        let column_n: HashSet<_> = get_selected_column_index(column_n).into_iter().collect();
        let prefix_size = if time.is_some() {
            size_of::<i32>() + size_of::<u32>() + size_of::<i64>()
        } else {
            size_of::<i32>() + size_of::<u32>()
        };
        let mut prefix = Vec::with_capacity(prefix_size);
        prefix.extend(model_id.to_be_bytes());
        prefix.extend(u32::to_be_bytes(0)); // placeholder for cluster_id
        if let Some(ts) = time {
            prefix.extend(ts.to_be_bytes());
        }
        let mut top_n_stats = vec![];
        for cluster_id in cluster_ids {
            prefix[size_of::<i32>()..size_of::<i32>() + size_of::<u32>()]
                .copy_from_slice(&cluster_id.to_be_bytes());

            let iter = self.prefix_iter(Direction::Forward, None, &prefix);
            for result in iter {
                let column_stats = result?;
                if column_stats.model_id != model_id {
                    continue;
                }
                if column_n.contains(&column_stats.column_index)
                    || column_1.contains(&column_stats.column_index)
                {
                    top_n_stats.push(column_stats);
                }
            }
        }

        let mut result = Vec::new();
        for col_n in column_n {
            let candidates: Vec<_> = top_n_stats
                .iter()
                .filter(|s| {
                    s.column_index == col_n && s.n_largest_count.top_n().len() > min_top_n_of_1_to_n
                })
                .map(|s| (s.cluster_id, s.batch_ts, s.n_largest_count.top_n().len()))
                .collect();

            let mut clusters = candidates.into_iter().fold(
                HashMap::new(),
                |mut acc: HashMap<_, Vec<_>>, (cluster_id, batch_ts, count)| {
                    let e = acc.entry(cluster_id).or_default();
                    e.push((batch_ts, count));
                    acc
                },
            );

            for counts in clusters.values_mut() {
                counts.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
                counts.sort_unstable_by_key(|b| std::cmp::Reverse(b.1));
            }

            let mut clusters: Vec<_> = clusters.into_iter().map(|(k, val)| (k, val[0])).collect();
            clusters.sort_unstable_by_key(|(cluster_id, _)| *cluster_id);
            clusters.sort_unstable_by_key(|(_, (batch_ts, _))| *batch_ts);
            clusters.truncate(number_of_top_n);

            let selected: HashSet<_> = clusters.iter().map(|(c, _)| *c).collect();
            let batches: HashSet<_> = clusters
                .into_iter()
                .map(|(_, (batch_ts, _))| batch_ts)
                .collect();
            let selected = top_n_stats
                .iter()
                .filter(|s| selected.contains(&s.cluster_id) && batches.contains(&s.batch_ts))
                .fold(
                    HashMap::new(),
                    |mut acc: HashMap<_, HashMap<_, Vec<&[_]>>>, s| {
                        let entry = acc.entry(s.cluster_id).or_default();
                        let e = entry.entry(s.column_index).or_default();
                        e.push(s.n_largest_count.top_n());
                        acc
                    },
                );

            result.push(to_multi_maps(col_n, selected)?);
        }

        Ok(result)
    }

    /// Gets the top N columns of a model.
    /// `cluster_ids`: retrieved by `load_cluster_ids(model_id)` and
    ///     limited by `get_limited_cluster_ids(..portion_of_clusters..)`
    /// `top_n`: the `CsvColumnExtra::column_top_n` value of the model.
    ///
    /// # Panics
    ///
    /// Panics if a selected index in `top_n` cannot fit in `i32`, or a returned
    /// column index cannot fit in `usize`.
    ///
    /// # Errors
    ///
    /// Returns an error if the supplied time is outside the `i64` nanosecond
    /// range, a database operation fails, a stored count cannot fit in `i64`,
    /// a per-value sum overflows `i64`, or a stored column index cannot fit in `i32`.
    pub fn get_top_columns_of_model(
        &self,
        model_id: u32,
        cluster_ids: Vec<u32>,
        top_n: &[bool],
        number_of_top_n: usize,
        time: Option<Timestamp>,
        portion_of_top_n: Option<f64>,
    ) -> Result<Vec<TopElementCountsByColumn>> {
        let columns = get_columns_for_top_n(top_n);
        let time = time.map(to_nanos).transpose()?;
        let prefix_size = if time.is_some() {
            size_of::<i32>() + size_of::<u32>() + size_of::<i64>()
        } else {
            size_of::<i32>() + size_of::<u32>()
        };
        let mut prefix = Vec::with_capacity(prefix_size);
        prefix.extend(model_id.to_be_bytes());
        prefix.extend(u32::to_be_bytes(0)); // placeholder for cluster_id
        if let Some(ts) = time {
            prefix.extend(ts.to_be_bytes());
        }

        let mut total_of_top_n: HashMap<_, HashMap<_, HashMap<String, i64>>> = HashMap::new();
        for cluster_id in cluster_ids {
            prefix[size_of::<i32>()..size_of::<i32>() + size_of::<u32>()]
                .copy_from_slice(&cluster_id.to_be_bytes());

            let iter = self.prefix_iter(Direction::Forward, None, &prefix);
            for result in iter {
                let column_stats = result?;

                if !columns.contains(&i32::try_from(column_stats.column_index)?) {
                    continue;
                }
                let entry = total_of_top_n
                    .entry(cluster_id)
                    .or_default()
                    .entry(column_stats.column_index)
                    .or_default();
                for ec in column_stats.n_largest_count.top_n() {
                    let count = i64::try_from(ec.count)
                        .context("converting stored column-statistics count to i64")?;
                    let sum = entry.entry(ec.value.to_string()).or_insert(0);
                    *sum = sum.checked_add(count).ok_or_else(|| {
                        anyhow::anyhow!("column-statistics per-value count sum overflows i64")
                    })?;
                }
            }
        }
        let limited_top_n = limited_top_n_of_clusters(
            total_of_top_n,
            portion_of_top_n.unwrap_or(DEFAULT_PORTION_OF_TOP_N),
        )?;

        Ok(to_element_counts(limited_top_n, number_of_top_n))
    }

    /// Gets top N IP addresses of a cluster.
    ///
    /// Typed IP addresses count in every column. In `address_columns` (zero-based
    /// training column numbers), text, enum and UTF-8 byte values also count if
    /// their text parses as an IP address. Raw address bytes do not count.
    /// Counts are summed by address in its usual text form. A column without
    /// an address is left out. An empty column list counts only typed addresses.
    ///
    /// `cluster_ids`: retrieved by `load_cluster_ids(model_id)` and
    ///     limited by `cluster_id: &str`.
    ///
    /// # Panics
    ///
    /// Panics if a returned column index cannot fit in `usize`.
    ///
    /// # Errors
    ///
    /// Returns an error if a database operation fails or a stored count cannot
    /// fit in `i64`. A per-value sum overflowing `i64` also returns an error.
    pub fn get_top_ip_addresses_of_cluster(
        &self,
        model_id: u32,
        cluster_ids: &[u32],
        size: usize,
        address_columns: &[u32],
    ) -> Result<Vec<TopElementCountsByColumn>> {
        use std::cmp::Reverse;

        if cluster_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut prefix = Vec::with_capacity(size_of::<u32>() + size_of::<u32>());
        prefix.extend(model_id.to_be_bytes());
        prefix.extend(u32::to_be_bytes(0)); // placeholder for cluster_id

        let mut top_n: HashMap<u32, HashMap<String, i64>> = HashMap::new();
        for cluster_id in cluster_ids {
            prefix[size_of::<u32>()..].copy_from_slice(&cluster_id.to_be_bytes());
            let iter = self.prefix_iter(Direction::Forward, None, &prefix);
            for result in iter {
                let column_stats = result?;
                if column_stats.model_id != model_id {
                    continue;
                }
                let mut addresses = top_ip_addresses(&column_stats, address_columns).peekable();
                if addresses.peek().is_none() {
                    continue;
                }
                let entry: &mut _ = top_n.entry(column_stats.column_index).or_default();
                for (address, count) in addresses {
                    let count = i64::try_from(count)
                        .context("converting stored column-statistics count to i64")?;
                    let sum = entry.entry(address.to_string()).or_insert(0);
                    *sum = sum.checked_add(count).ok_or_else(|| {
                        anyhow::anyhow!("column-statistics per-value count sum overflows i64")
                    })?;
                }
            }
        }

        let mut top_n: Vec<TopElementCountsByColumn> = top_n
            .into_iter()
            .map(|t| {
                let mut top_n: Vec<ElementCount> =
                    t.1.into_iter()
                        .map(|t| ElementCount {
                            value: t.0,
                            count: t.1,
                        })
                        .collect();
                top_n.sort_by_key(|v| Reverse(v.count));
                top_n.truncate(size);
                TopElementCountsByColumn {
                    column_index: t.0.to_usize().expect("column index < usize::max"),
                    counts: top_n,
                }
            })
            .collect();
        top_n.sort_by_key(|v| v.column_index);
        Ok(top_n)
    }

    /// Gets top N IP addresses of a model.
    ///
    /// Typed IP addresses count in every column. In `address_columns` (zero-based
    /// training column numbers), text, enum and UTF-8 byte values also count if
    /// their text parses as an IP address. Raw address bytes do not count.
    /// Counts are summed by address in its usual text form, and
    /// `portion_of_top_n` is a portion of addresses only. A column without an
    /// address is left out. An empty column list counts only typed addresses.
    ///
    /// `cluster_ids`: retrieved by `load_cluster_ids_with_size_limit(model_id, portion_of_cluster)`.
    ///
    /// # Panics
    ///
    /// Panics if a returned column index cannot fit in `usize`.
    ///
    /// # Errors
    ///
    /// Returns an error if the supplied time is outside the `i64` nanosecond
    /// range, a database operation fails, a stored count cannot fit in `i64`,
    /// or a per-value sum overflows `i64`.
    pub fn get_top_ip_addresses_of_model(
        &self,
        model_id: u32,
        cluster_ids: &[u32],
        size: usize, // number of top N IP addresses to return
        time: Option<Timestamp>,
        portion_of_top_n: Option<f64>,
        address_columns: &[u32],
    ) -> Result<Vec<TopElementCountsByColumn>> {
        let time = time.map(to_nanos).transpose()?.map(i64::to_be_bytes);
        let mut total_of_top_n: HashMap<_, HashMap<_, HashMap<String, i64>>> = HashMap::new();
        let prefix_size = if time.is_some() {
            size_of::<i32>() + size_of::<u32>() + size_of::<i64>()
        } else {
            size_of::<i32>() + size_of::<u32>()
        };
        let mut prefix = Vec::with_capacity(prefix_size);
        prefix.extend(model_id.to_be_bytes());
        prefix.extend(u32::to_be_bytes(0)); // placeholder for cluster_id
        if let Some(ts) = time {
            prefix.extend(ts);
        }

        for &cluster_id in cluster_ids {
            prefix[size_of::<i32>()..size_of::<i32>() + size_of::<u32>()]
                .copy_from_slice(&cluster_id.to_be_bytes());

            let iter = self.prefix_iter(Direction::Forward, None, &prefix);
            for result in iter {
                let column_stats = result?;
                if column_stats.model_id != model_id {
                    continue;
                }
                let mut addresses = top_ip_addresses(&column_stats, address_columns).peekable();
                if addresses.peek().is_none() {
                    continue;
                }
                let entry = total_of_top_n
                    .entry(cluster_id)
                    .or_default()
                    .entry(column_stats.column_index)
                    .or_default();
                for result in addresses.map(|(address, count)| {
                    count
                        .to_i64()
                        .map(|count| (address.to_string(), count))
                        .ok_or_else(|| anyhow::anyhow!("Count {count} is too large to fit in i64"))
                }) {
                    let (value, count) = result?;
                    let sum = entry.entry(value).or_insert(0);
                    *sum = sum.checked_add(count).ok_or_else(|| {
                        anyhow::anyhow!("column-statistics per-value count sum overflows i64")
                    })?;
                }
            }
        }
        let limited_top_n = limited_top_n_of_clusters(
            total_of_top_n,
            portion_of_top_n.unwrap_or(DEFAULT_PORTION_OF_TOP_N),
        )?;
        Ok(to_element_counts(limited_top_n, size))
    }

    /// Returns the number of rounds in the given cluster.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record cannot be decoded.
    pub fn count_rounds_by_cluster(&self, model_id: u32, cluster_id: u32) -> Result<i64> {
        let mut prefix = model_id.to_be_bytes().to_vec();
        prefix.extend(cluster_id.to_be_bytes());
        let iter = self.prefix_iter(Direction::Forward, None, &prefix);
        let rounds = iter
            .map(|result| result.map(|stats| stats.batch_ts))
            .collect::<Result<HashSet<_>>>()?;
        i64::try_from(rounds.len()).map_err(|_| anyhow::anyhow!("Failed to convert count to i64"))
    }

    /// Returns a page of distinct round timestamps for the given cluster.
    ///
    /// Each round corresponds to a unique `batch_ts`. Multiple column-statistics
    /// rows that share the same `batch_ts` are collapsed into a single entry.
    ///
    /// When `is_first` is `true`, pagination proceeds forward from the oldest
    /// rounds and `after` is an exclusive lower bound: rounds at exactly
    /// `after` are omitted and only strictly later rounds are returned.
    ///
    /// When `is_first` is `false`, pagination proceeds backward from the newest
    /// rounds and `before` is an exclusive upper bound: rounds at exactly
    /// `before` are omitted and only strictly earlier rounds are returned.
    /// Results are still returned in ascending timestamp order.
    ///
    /// Returns at most `limit` rounds. When `limit` is `0`, returns an empty
    /// list without scanning the table.
    ///
    /// # Errors
    ///
    /// Returns an error if a used boundary is outside the i64 nanosecond range, or if
    /// the database operation fails.
    pub fn load_rounds_by_cluster(
        &self,
        model_id: u32,
        cluster_id: u32,
        after: &Option<Timestamp>,
        before: &Option<Timestamp>,
        is_first: bool,
        limit: usize,
    ) -> Result<(i32, Vec<Timestamp>)> {
        let model_id_i32 = i32::try_from(model_id)?;
        if limit == 0 {
            return Ok((model_id_i32, Vec::new()));
        }

        let mut prefix = model_id.to_be_bytes().to_vec();
        prefix.extend(cluster_id.to_be_bytes());
        let boundary = if is_first { after } else { before };
        let boundary_ts = boundary.map(to_nanos).transpose()?;
        let seek_key = boundary_ts.map(|batch_ts| round_seek_key(model_id, cluster_id, batch_ts));
        let direction = if is_first {
            Direction::Forward
        } else {
            Direction::Reverse
        };
        let from = seek_key.as_deref();
        let iter = self.prefix_iter(direction, from, &prefix);

        let mut rounds = Vec::new();
        let mut last_batch_ts = None;
        for result in iter {
            let column_stats = result?;
            if boundary_ts == Some(column_stats.batch_ts)
                || last_batch_ts == Some(column_stats.batch_ts)
            {
                continue;
            }

            last_batch_ts = Some(column_stats.batch_ts);
            rounds.push(from_nanos(column_stats.batch_ts)?);
            if rounds.len() >= limit {
                break;
            }
        }

        if !is_first {
            rounds.reverse();
        }

        Ok((model_id_i32, rounds))
    }

    /// Returns the type of each column of a model.
    ///
    /// A column with an IP address among its stored values is one of IP
    /// addresses. Any other has the type of its most frequent value.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored column type is unsupported, or if
    /// the database operation fails.
    pub fn get_column_types_of_model(
        &self,
        model_id: u32,
    ) -> Result<Vec<crate::StructuredColumnType>> {
        let prefix = model_id.to_be_bytes();

        if let Some(first) = self.prefix_iter(Direction::Forward, None, &prefix).next() {
            let column_stats = first?;
            let key = column_stats.unique_key();
            let iter = self.prefix_iter(
                Direction::Forward,
                None,
                &key[..key.len() - size_of::<u32>()],
            );
            let mut column_types = Vec::new();
            for result in iter {
                let column_stats = result?;
                if column_stats.model_id == model_id {
                    column_types.push(crate::StructuredColumnType::try_from((
                        i32::try_from(column_stats.column_index)?,
                        get_column_type(&column_stats)
                            .ok_or(anyhow::anyhow!("Unsupported column type"))?,
                    ))?);
                }
            }
            return Ok(column_types);
        }

        Ok(Vec::new())
    }
}

/// #Panics
///
/// Panics if the indices of selected columns are not valid `u32` values.
fn get_selected_column_index(columns: &[bool]) -> Vec<u32> {
    // Collect the indices of columns that are marked as selected.
    columns
        .iter()
        .enumerate()
        .filter_map(|(index, &is_selected)| {
            if is_selected {
                Some(index.to_u32().expect("column index < u32::max"))
            } else {
                None
            }
        })
        .collect()
}

/// The values of `column_stats` that are IP addresses, with their counts.
fn ip_addresses(column_stats: &ColumnStats) -> impl Iterator<Item = &structured::ElementCount> {
    column_stats
        .n_largest_count
        .top_n()
        .iter()
        .filter(|ec| matches!(ec.value, Element::IpAddr(_)))
}

/// Parses textual addresses only in the caller's address columns. The typed
/// iterator above remains separate because column type detection must not parse
/// text into a different type.
fn top_ip_addresses<'a>(
    column_stats: &'a ColumnStats,
    address_columns: &[u32],
) -> impl Iterator<Item = (IpAddr, usize)> + 'a {
    let parse_text = address_columns.contains(&column_stats.column_index);
    column_stats
        .n_largest_count
        .top_n()
        .iter()
        .filter_map(move |ec| {
            let address = match &ec.value {
                Element::IpAddr(address) => Some(*address),
                Element::Text(text) | Element::Enum(text) if parse_text => text.parse().ok(),
                Element::Binary(bytes) if parse_text => std::str::from_utf8(bytes)
                    .ok()
                    .and_then(|text| text.parse().ok()),
                _ => None,
            }?;
            Some((address, ec.count))
        })
}

fn get_column_type(column_stats: &ColumnStats) -> Option<i32> {
    // Determine the column type based on the mode of n_largest_count.
    // This is a simplified mapping; adjust as necessary for your application.
    //
    // A column of IP addresses can also hold the text of cells that are none,
    // and such a text can be its mode.
    if ip_addresses(column_stats).next().is_some() {
        return Some(5);
    }
    match &column_stats.n_largest_count.mode() {
        Some(Element::Int(_)) => Some(1),
        Some(Element::Enum(_)) => Some(2),
        Some(Element::FloatRange(_)) => Some(3),
        Some(Element::Text(_)) => Some(4),
        Some(Element::IpAddr(_)) => Some(5),
        Some(Element::DateTime(_)) => Some(6),
        Some(Element::Binary(_)) => Some(7),
        _ => None,
    }
}

fn get_columns_for_top_n(top_n: &[bool]) -> HashSet<i32> {
    // Collect the indices of columns that are marked for top N.
    top_n
        .iter()
        .enumerate()
        .filter_map(|(index, &is_top_n)| {
            if is_top_n {
                Some(index.to_i32().expect("column index < i32::max"))
            } else {
                None
            }
        })
        .collect()
}

/// Selects values within each cluster by ratio, then aggregates across clusters.
///
/// # Errors
///
/// Returns an error if a cross-cluster per-value count sum overflows `i64`.
fn limited_top_n_of_clusters(
    top_n_of_clusters: HashMap<u32, HashMap<u32, HashMap<String, i64>>>,
    limit_rate: f64,
) -> Result<HashMap<u32, HashMap<String, i64>>> {
    use std::cmp::Reverse;

    let mut top_n_total: HashMap<u32, HashMap<String, i64>> = HashMap::new(); // (usize, (String, BigDecimal)) = (column_index, (Ip Address, size))
    for (_, top_n) in top_n_of_clusters {
        for (column_index, t) in top_n {
            let total_sizes: i128 = t.values().map(|&size| i128::from(size)).sum();
            let mut top_n: Vec<(String, i64)> = t.into_iter().collect();
            top_n.sort_by_key(|v| Reverse(v.1));

            // Only exactly 1.0 uses the integer total; nearby ratios retain float rounding.
            #[allow(clippy::float_cmp)]
            let size_including_ips = if limit_rate == 1.0 {
                total_sizes
            } else {
                // Non-default ratios preserve the existing floating-point rounding.
                i128::from_f64((total_sizes.to_f64().unwrap_or(0.0) * limit_rate).trunc())
                    .unwrap_or_else(|| i128::from(DEFAULT_NUMBER_OF_COLUMN))
            };

            let mut sum_sizes = 0_i128;
            for (ip, size) in top_n {
                sum_sizes += i128::from(size);
                let sum = top_n_total
                    .entry(column_index)
                    .or_default()
                    .entry(ip)
                    .or_insert(0);
                *sum = sum.checked_add(size).ok_or_else(|| {
                    anyhow::anyhow!("cross-cluster per-value count sum overflows i64")
                })?;
                if sum_sizes > size_including_ips {
                    break;
                }
            }
        }
    }

    Ok(top_n_total)
}

fn to_element_counts(
    top_n_total: HashMap<u32, HashMap<String, i64>>,
    number_of_top_n: usize,
) -> Vec<TopElementCountsByColumn> {
    let mut top_n: Vec<TopElementCountsByColumn> = top_n_total
        .into_iter()
        .map(|(column_index, map)| {
            let mut top_n: Vec<ElementCount> = map
                .into_iter()
                .map(|(dsc, size)| ElementCount {
                    value: dsc,
                    count: size,
                })
                .collect();
            top_n
                .sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
            top_n.truncate(number_of_top_n);
            TopElementCountsByColumn {
                column_index: usize::try_from(column_index).expect("column index < usize::max"),
                counts: top_n,
            }
        })
        .collect();
    top_n.sort_by_key(|v| v.column_index);

    top_n
}

fn from_nanos(timestamp: i64) -> Result<Timestamp> {
    crate::timestamp::from_i64_nanos(timestamp)
        .map_err(|_| anyhow::anyhow!("Invalid timestamp: {timestamp}"))
}

fn to_nanos(date: Timestamp) -> Result<i64> {
    crate::timestamp::to_i64_nanos(date)
        .map_err(|_| anyhow::anyhow!("timestamp is outside the i64 nanosecond range: {date}"))
}

fn to_multi_maps(
    column: u32,
    selected: HashMap<u32, HashMap<u32, Vec<&[structured::ElementCount]>>>,
) -> Result<TopMultimaps> {
    let n_index = column.to_usize().expect("column index < usize::max");
    let mut clusters = Vec::with_capacity(selected.len());
    for (cluster_id, v) in selected {
        let mut columns = Vec::with_capacity(v.len());
        for (col, top_n) in v {
            columns.push(TopElementCountsByColumn {
                column_index: col.to_usize().expect("column index < usize::max"),
                counts: top_n
                    .into_iter()
                    .flat_map(|ecs| ecs.iter())
                    .map(|ec| {
                        Ok(ElementCount {
                            value: ec.value.to_string(),
                            count: i64::try_from(ec.count)
                                .context("converting stored column-statistics count to i64")?,
                        })
                    })
                    .collect::<Result<_>>()?,
            });
        }
        clusters.push(TopColumnsOfCluster {
            cluster_id,
            columns,
        });
    }
    Ok(TopMultimaps {
        n_index,
        selected: clusters,
    })
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ColumnStats {
    pub model_id: u32,
    pub cluster_id: u32,
    pub batch_ts: i64,
    pub column_index: u32,
    pub description: Description,
    pub n_largest_count: NLargestCount,
}

impl FromKeyValue for ColumnStats {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let key = Key::from_be_bytes(key)?;

        let value: Value = super::deserialize(value)?;

        Ok(Self {
            model_id: key.model_id,
            cluster_id: key.cluster_id,
            batch_ts: key.batch_ts,
            column_index: key.column_index,
            description: value.description,
            n_largest_count: value.n_largest_count,
        })
    }
}

impl UniqueKey for ColumnStats {
    type AsBytes<'a> = Vec<u8>;

    fn unique_key(&self) -> Vec<u8> {
        Key {
            cluster_id: self.cluster_id,
            batch_ts: self.batch_ts,
            column_index: self.column_index,
            model_id: self.model_id,
        }
        .to_bytes()
    }
}

impl ValueTrait for ColumnStats {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        super::serialize(&Value {
            description: self.description.clone(),
            n_largest_count: self.n_largest_count.clone(),
        })
        .expect("serializable")
    }
}

struct Key {
    pub model_id: u32,
    pub cluster_id: u32,
    pub batch_ts: i64,
    pub column_index: u32,
}

fn round_seek_key(model_id: u32, cluster_id: u32, batch_ts: i64) -> Vec<u8> {
    let mut key = Vec::with_capacity(size_of::<u32>() * 2 + size_of::<i64>());
    key.extend(model_id.to_be_bytes());
    key.extend(cluster_id.to_be_bytes());
    key.extend(batch_ts.to_be_bytes());
    key
}

impl Key {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let capacity = size_of::<i32>() + size_of::<i64>() + size_of::<u32>() * 2;

        let mut buf = Vec::with_capacity(capacity);
        buf.extend(self.model_id.to_be_bytes());
        buf.extend(self.cluster_id.to_be_bytes());
        buf.extend(self.batch_ts.to_be_bytes());
        buf.extend(self.column_index.to_be_bytes());

        buf
    }

    pub fn from_be_bytes(buf: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            buf.len() == 20,
            "invalid ColumnStats key length: {}",
            buf.len()
        );
        let (val, rest) = buf.split_at(size_of::<i32>());

        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(val);
        let model_id = u32::from_be_bytes(buf);

        let (val, rest) = rest.split_at(size_of::<u32>());
        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(val);
        let cluster_id = u32::from_be_bytes(buf);

        let (val, rest) = rest.split_at(size_of::<i64>());
        let mut buf = [0; size_of::<i64>()];
        buf.copy_from_slice(val);
        let batch_ts = i64::from_be_bytes(buf);

        let mut buf = [0; size_of::<u32>()];
        buf.copy_from_slice(rest);
        let column_index = u32::from_be_bytes(buf);

        Ok(Self {
            model_id,
            cluster_id,
            batch_ts,
            column_index,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Value {
    pub description: Description,
    pub n_largest_count: NLargestCount,
}

#[cfg(test)]
mod tests {
    #[test]
    fn malformed_records_are_reported_or_removed_by_key() {
        for len in [0, 19, 21] {
            assert!(Key::from_be_bytes(&vec![0; len]).is_err());
        }
        assert!(Key::from_be_bytes(&[0; 20]).is_ok());
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let stats = ColumnStats {
            model_id: 1,
            cluster_id: 1,
            batch_ts: 1,
            column_index: 0,
            description: Description::default(),
            n_largest_count: NLargestCount::default(),
        };
        table.insert(&stats).unwrap();
        let corrupt = Key {
            model_id: 1,
            cluster_id: 1,
            batch_ts: 2,
            column_index: 0,
        }
        .to_bytes();
        table.map.put(&corrupt, &[0; 3]).unwrap();
        assert!(table.count_rounds_by_cluster(1, 1).is_err());
        let mut short = 1_u32.to_be_bytes().to_vec();
        short.extend([0; 9]);
        table.map.put(&short, &[0; 3]).unwrap();
        let results: Vec<_> = table.iter(Direction::Forward, None).collect();
        assert_eq!(results.iter().filter(|item| item.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|item| item.is_err()).count(), 2);
        let cutoff = crate::test::from_second(1, 0);
        assert!(table.remove_older_than(cutoff).is_err());
        table.map.delete(&short).unwrap();
        let future = ColumnStats {
            model_id: 2,
            batch_ts: 2_000_000_000,
            ..stats.clone()
        };
        table.insert(&future).unwrap();
        assert_eq!(table.remove_older_than(cutoff).unwrap(), 2);
        assert!(table.map.get(&future.unique_key()).unwrap().is_some());
        table.insert(&stats).unwrap();
        table.map.put(&short, &[0; 3]).unwrap();
        table.remove_by_model(1).unwrap();
        assert!(table.map.get(&short).unwrap().is_none());
        assert!(table.map.get(&stats.unique_key()).unwrap().is_none());
        assert!(table.map.get(&future.unique_key()).unwrap().is_some());
    }

    use std::collections::HashMap;
    use std::sync::Arc;

    use structured::{Description, Element, NLargestCount};
    use structured::{ElementCount, FloatRange};

    use super::*;
    use crate::Store;
    use crate::test::{DbGuard, acquire_db_permit};

    /// The stored bytes of a `column stats` row are pinned: they are the same
    /// with `structured` 0.17 and 0.18, so rows written by either decode with
    /// the other.
    #[test]
    fn stored_column_stats_bytes_are_pinned() {
        use std::net::{IpAddr, Ipv4Addr};

        let count = |value, count| ElementCount { value, count };
        let stats = ColumnStats {
            model_id: 1,
            cluster_id: 2,
            batch_ts: 3,
            column_index: 4,
            description: Description::new(
                5,
                Some(1.5),
                Some(0.25),
                Some(Element::Int(-3)),
                Some(Element::Int(7)),
            ),
            n_largest_count: NLargestCount::new(
                5,
                vec![
                    count(Element::Int(-3), 4),
                    count(Element::Float(2.5), 3),
                    count(Element::Text("ab".to_string()), 2),
                    count(Element::IpAddr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 1),
                    count(
                        Element::DateTime(
                            structured::DateTime::new(2024, 6, 15, 10, 30, 45, 123_000_000)
                                .unwrap(),
                        ),
                        1,
                    ),
                ],
                Some(Element::Int(-3)),
            ),
        };

        let value = stats.value();
        assert_eq!(value.len(), 81);
        assert_eq!(
            data_encoding::HEXLOWER.encode(&value),
            "0501000000000000f83f01000000000000d03f01000501000e050500050403000000000000044003\
             050261620207000a000001010817323032342d30362d31355431303a33303a34352e313233010100\
             05"
        );
        let decoded = ColumnStats::from_key_value(&stats.unique_key(), &value).unwrap();
        assert_eq!(decoded, stats);
    }

    #[test]
    fn test_column_stats() {
        use structured::{Description, NLargestCount};
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let stats = super::ColumnStats {
            cluster_id: 42,
            batch_ts: 1_622_547_800,
            column_index: 0,
            model_id: 1,
            description: Description::default(),
            n_largest_count: NLargestCount::default(),
        };
        table.insert(&stats).unwrap();
        let retrieved = table.get(1_622_547_800, 1, 42).next().unwrap().unwrap();
        assert_eq!(retrieved, stats);
    }

    #[test]
    fn test_insert_and_get_column_statistics() {
        use structured::{ColumnStatistics, Description, Element, NLargestCount};

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let cluster_id = 1;
        let model_id = 99;
        let batch_ts = crate::test::utc(2023, 6, 1, 0, 0, 0);

        let statistics = vec![(
            cluster_id,
            vec![ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::new(
                    2,
                    vec![
                        ElementCount {
                            value: Element::Int(1),
                            count: 10,
                        },
                        ElementCount {
                            value: Element::Int(2),
                            count: 5,
                        },
                    ],
                    Some(Element::Int(1)),
                ),
            }],
        )];

        table
            .insert_column_statistics(statistics, model_id, batch_ts)
            .unwrap();

        let stats = table
            .get_column_statistics(model_id, cluster_id, vec![batch_ts])
            .unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].column_index, 0);
        assert_eq!(
            stats[0].column_stats.n_largest_count.number_of_elements(),
            2
        );
    }

    /// Repeating an identical call succeeds and leaves the rows as the first
    /// call did.
    #[test]
    fn insert_column_statistics_repeat_is_a_no_op() {
        use structured::ColumnStatistics;

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let batch_ts = crate::test::utc(2023, 6, 1, 0, 0, 0);
        let statistics = || {
            vec![(
                3,
                vec![
                    ColumnStatistics {
                        description: Description::default(),
                        n_largest_count: NLargestCount::new(
                            1,
                            vec![ElementCount {
                                value: Element::Int(1),
                                count: 10,
                            }],
                            Some(Element::Int(1)),
                        ),
                    },
                    ColumnStatistics {
                        description: Description::default(),
                        n_largest_count: NLargestCount::default(),
                    },
                ],
            )]
        };

        table
            .insert_column_statistics(statistics(), 8, batch_ts)
            .unwrap();
        let first: Vec<_> = table
            .iter(Direction::Forward, None)
            .map(Result::unwrap)
            .collect();
        assert_eq!(first.len(), 2);

        table
            .insert_column_statistics(statistics(), 8, batch_ts)
            .unwrap();
        let second: Vec<_> = table
            .iter(Direction::Forward, None)
            .map(Result::unwrap)
            .collect();
        assert_eq!(second, first);
    }

    #[test]
    fn test_count_rounds_by_cluster() {
        use structured::{ColumnStatistics, Description, Element, NLargestCount};

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let cluster_id = 11;
        let model_id = 2;

        let batch1 = crate::test::utc(2023, 1, 1, 0, 0, 0);
        let batch2 = crate::test::utc(2023, 2, 1, 0, 0, 0);

        let stats1 = ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(
                1,
                vec![ElementCount {
                    value: Element::Int(42),
                    count: 7,
                }],
                Some(Element::Int(42)),
            ),
        };

        let stats2 = ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(
                1,
                vec![ElementCount {
                    value: Element::Int(83),
                    count: 3,
                }],
                Some(Element::Int(83)),
            ),
        };

        table
            .insert_column_statistics(vec![(cluster_id, vec![stats1])], model_id, batch1)
            .unwrap();

        table
            .insert_column_statistics(vec![(cluster_id, vec![stats2])], model_id, batch2)
            .unwrap();

        let count = table.count_rounds_by_cluster(2, cluster_id).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn test_load_rounds_by_cluster() {
        use structured::{ColumnStatistics, Description, Element, NLargestCount};

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let cluster_id = 123;
        let model_id = 42_u32;

        let batches: Vec<_> = (1..=4)
            .map(|month| crate::test::utc(2024, month, 10, 0, 0, 0))
            .collect();

        let stats = ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(
                1,
                vec![ElementCount {
                    value: Element::Int(5),
                    count: 1,
                }],
                Some(Element::Int(5)),
            ),
        };

        for batch in &batches {
            table
                .insert_column_statistics(
                    vec![(cluster_id, vec![stats.clone(), stats.clone()])],
                    model_id,
                    *batch,
                )
                .unwrap();
        }

        let (retrieved_model_id, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &None, &None, true, 2)
            .unwrap();

        assert_eq!(u32::try_from(retrieved_model_id).unwrap(), model_id);
        assert_eq!(rounds, batches[..2]);

        let (_, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &Some(batches[1]), &None, true, 2)
            .unwrap();
        assert_eq!(rounds, batches[2..]);

        let (_, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &None, &None, false, 2)
            .unwrap();
        assert_eq!(rounds, batches[2..]);

        let (_, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &None, &Some(batches[2]), false, 2)
            .unwrap();
        assert_eq!(rounds, batches[..2]);

        let (_, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &Some(batches[3]), &None, true, 2)
            .unwrap();
        assert_eq!(rounds, Vec::<jiff::Timestamp>::new());

        let (retrieved_model_id, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &None, &None, true, 0)
            .unwrap();
        assert_eq!(u32::try_from(retrieved_model_id).unwrap(), model_id);
        assert_eq!(rounds, Vec::<jiff::Timestamp>::new());

        let (_, rounds) = table
            .load_rounds_by_cluster(model_id, cluster_id, &None, &Some(batches[0]), false, 2)
            .unwrap();
        assert_eq!(rounds, Vec::<jiff::Timestamp>::new());
    }

    #[test]
    fn round_limits_and_unused_boundaries() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let model_id = 42;
        let cluster_id = 123;
        let batches: Vec<_> = (1..=3)
            .map(|month| crate::test::utc(2024, month, 10, 0, 0, 0))
            .collect();
        for is_first in [true, false] {
            assert_eq!(
                table
                    .load_rounds_by_cluster(
                        model_id,
                        cluster_id,
                        &None,
                        &None,
                        is_first,
                        usize::MAX
                    )
                    .unwrap()
                    .1,
                Vec::<jiff::Timestamp>::new()
            );
        }

        for batch in &batches {
            let stats = structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            };
            table
                .insert_column_statistics(
                    vec![(cluster_id, vec![stats.clone(), stats])],
                    model_id,
                    *batch,
                )
                .unwrap();
        }
        let invalid = crate::test::utc(3000, 1, 1, 0, 0, 0);
        for is_first in [true, false] {
            let (_, rounds) = table
                .load_rounds_by_cluster(model_id, cluster_id, &None, &None, is_first, usize::MAX)
                .unwrap();
            assert_eq!(rounds, batches);
            assert_eq!(
                table
                    .load_rounds_by_cluster(
                        model_id,
                        cluster_id,
                        &Some(invalid),
                        &Some(invalid),
                        is_first,
                        0
                    )
                    .unwrap()
                    .1,
                Vec::<jiff::Timestamp>::new()
            );
        }
        let (_, rounds) = table
            .load_rounds_by_cluster(
                model_id,
                cluster_id,
                &None,
                &Some(invalid),
                true,
                usize::MAX,
            )
            .unwrap();
        assert_eq!(rounds, batches);
        let (_, rounds) = table
            .load_rounds_by_cluster(
                model_id,
                cluster_id,
                &Some(invalid),
                &None,
                false,
                usize::MAX,
            )
            .unwrap();
        assert_eq!(rounds, batches);
    }

    #[test]
    fn round_seek_key_matches_stored_key_prefix() {
        let model_id = 42;
        let cluster_id = 123;
        let batch_ts = 1_704_844_800;
        let stored_key = Key {
            model_id,
            cluster_id,
            batch_ts,
            column_index: 7,
        }
        .to_bytes();

        assert!(stored_key.starts_with(&round_seek_key(model_id, cluster_id, batch_ts)));
    }

    #[test]
    fn test_get_column_types_of_model() {
        use structured::{ColumnStatistics, Description, Element, NLargestCount};

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let model_id = 101;
        let cluster_id = 7;
        let batch_ts = crate::test::utc(2023, 3, 15, 0, 0, 0);

        let stats = ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(
                1,
                vec![ElementCount {
                    value: Element::IpAddr("127.0.0.1".parse().unwrap()),
                    count: 1,
                }],
                Some(Element::IpAddr("127.0.0.1".parse().unwrap())),
            ),
        };

        table
            .insert_column_statistics(vec![(cluster_id, vec![stats])], model_id, batch_ts)
            .unwrap();

        let column_types = table.get_column_types_of_model(model_id).unwrap();
        assert_eq!(column_types.len(), 1);
        assert_eq!(column_types[0].column_index, 0);
    }
    #[test]
    fn test_get_selected_column_index() {
        let columns = vec![false, true, false, true];
        let indices = get_selected_column_index(&columns);
        assert_eq!(indices, vec![1, 3]);
    }

    #[test]
    fn test_get_columns_for_top_n() {
        let top_n = vec![true, false, true];
        let indices = get_columns_for_top_n(&top_n);
        assert!(indices.contains(&0));
        assert!(indices.contains(&2));
        assert!(!indices.contains(&1));
    }

    #[test]
    fn test_get_column_type_variants() {
        let mut column_stats = ColumnStats {
            cluster_id: 0,
            batch_ts: 0,
            column_index: 0,
            model_id: 0,
            description: Description::default(),
            n_largest_count: NLargestCount::default(),
        };

        let variants = vec![
            (Element::Int(1), 1),
            (Element::Enum("abc".into()), 2),
            (
                Element::FloatRange(FloatRange {
                    smallest: 1.0,
                    largest: 2.0,
                }),
                3,
            ),
            (Element::Text("text".into()), 4),
            (Element::IpAddr("127.0.0.1".parse().unwrap()), 5),
            (
                Element::DateTime(structured::DateTime::new(2024, 1, 1, 0, 0, 0, 0).unwrap()),
                6,
            ),
            (Element::Binary(vec![1, 2, 3]), 7),
        ];

        for (element, expected_type) in variants {
            column_stats.n_largest_count = NLargestCount::new(1, vec![], Some(element));
            assert_eq!(get_column_type(&column_stats), Some(expected_type));
        }
    }

    #[test]
    fn test_from_and_to_timestamp() {
        let now = crate::test::utc(2024, 1, 1, 12, 0, 0);
        let ts = to_nanos(now).unwrap();
        let restored = from_nanos(ts).unwrap();
        assert_eq!(restored, now);
    }

    #[test]
    fn test_key_to_and_from_bytes() {
        let original = Key {
            cluster_id: 42,
            batch_ts: 123_456_789,
            column_index: 7,
            model_id: 99,
        };
        let bytes = original.to_bytes();
        let parsed = Key::from_be_bytes(&bytes).unwrap();
        assert_eq!(parsed.cluster_id, original.cluster_id);
        assert_eq!(parsed.batch_ts, original.batch_ts);
        assert_eq!(parsed.column_index, original.column_index);
        assert_eq!(parsed.model_id, original.model_id);
    }

    #[test]
    fn test_limited_top_n_of_clusters() {
        let mut input: HashMap<u32, HashMap<u32, HashMap<String, i64>>> = HashMap::new();
        input.insert(
            1,
            vec![
                (0, vec![("a".to_string(), 10), ("b".to_string(), 5)]),
                (1, vec![("c".to_string(), 20), ("d".to_string(), 10)]),
            ]
            .into_iter()
            .map(|(col, data)| (col, data.into_iter().collect()))
            .collect(),
        );

        let limited = limited_top_n_of_clusters(input, 0.5).unwrap();
        assert!(limited.contains_key(&0));
        assert!(limited.contains_key(&1));
    }

    #[test]
    fn test_to_element_counts() {
        let mut map = HashMap::new();
        map.insert(
            0,
            vec![("x".to_string(), 100), ("y".to_string(), 50)]
                .into_iter()
                .collect(),
        );
        let result = to_element_counts(map, 1);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].counts.len(), 1);
        assert_eq!(result[0].counts[0].value, "x");
    }

    #[test]
    fn test_to_multi_maps_basic() {
        let mut selected: HashMap<u32, HashMap<u32, Vec<&[ElementCount]>>> = HashMap::new();
        let cluster_id = 1u32;
        let column_index = 0u32;
        let data = vec![ElementCount {
            value: Element::Int(1),
            count: 42,
        }];

        selected
            .entry(cluster_id)
            .or_default()
            .insert(column_index, vec![&data]);

        let result = to_multi_maps(0, selected).unwrap();
        assert_eq!(result.n_index, 0);
        assert_eq!(result.selected.len(), 1);
        assert_eq!(result.selected[0].cluster_id, 1);
        assert_eq!(result.selected[0].columns[0].counts[0].count, 42);
    }

    #[cfg(target_pointer_width = "64")]
    fn ip_statistics(counts: &[usize]) -> structured::ColumnStatistics {
        let elements: Vec<_> = counts
            .iter()
            .enumerate()
            .map(|(index, &count)| ElementCount {
                value: Element::IpAddr(
                    std::net::Ipv4Addr::new(192, 0, 2, u8::try_from(index + 1).unwrap()).into(),
                ),
                count,
            })
            .collect();
        let mode = elements.first().map(|ec| ec.value.clone());
        structured::ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(counts.len(), elements, mode),
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_top_queries_count_conversion_errors() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let time = from_nanos(0).unwrap();
        let count = usize::try_from(i64::MAX).unwrap() + 1;
        table
            .insert_column_statistics(vec![(1, vec![ip_statistics(&[count])])], 1, time)
            .unwrap();

        assert!(
            table
                .get_top_columns_of_model(1, vec![1], &[true], 3, None, None)
                .is_err()
        );
        assert!(
            table
                .get_top_ip_addresses_of_cluster(1, &[1], 3, &[])
                .is_err()
        );
        assert!(
            table
                .get_top_multimaps_of_model(1, vec![1], (&[true], &[true]), 3, 0, None)
                .is_err()
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_top_queries_count_sum_overflow_across_batches() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        for (batch, count) in [(0, usize::try_from(i64::MAX).unwrap()), (1, 1)] {
            table
                .insert_column_statistics(
                    vec![(1, vec![ip_statistics(&[count])])],
                    1,
                    from_nanos(batch).unwrap(),
                )
                .unwrap();
        }

        assert!(
            table
                .get_top_columns_of_model(1, vec![1], &[true], 3, None, None)
                .is_err()
        );
        assert!(
            table
                .get_top_ip_addresses_of_cluster(1, &[1], 3, &[])
                .is_err()
        );
        assert!(
            table
                .get_top_ip_addresses_of_model(1, &[1], 3, None, None, &[])
                .is_err()
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_top_queries_count_sum_overflow_across_clusters() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        table
            .insert_column_statistics(
                vec![
                    (
                        1,
                        vec![ip_statistics(&[usize::try_from(i64::MAX).unwrap()])],
                    ),
                    (2, vec![ip_statistics(&[1])]),
                ],
                1,
                from_nanos(0).unwrap(),
            )
            .unwrap();

        assert!(
            table
                .get_top_columns_of_model(1, vec![1, 2], &[true], 3, None, None)
                .is_err()
        );
        assert!(
            table
                .get_top_ip_addresses_of_model(1, &[1, 2], 3, None, None, &[])
                .is_err()
        );
        assert!(
            table
                .get_top_ip_addresses_of_cluster(1, &[1, 2], 3, &[])
                .is_err()
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_top_queries_large_ratio_totals() {
        let max = usize::try_from(i64::MAX).unwrap();
        for (counts, ratio) in [
            (vec![max, 1], None),
            (vec![max, 3, 3], None),
            (vec![max, max / 2], Some(0.9)),
        ] {
            let (_permit, store) = setup_store();
            let table = store.column_stats_map();
            table
                .insert_column_statistics(
                    vec![(1, vec![ip_statistics(&counts)])],
                    1,
                    from_nanos(0).unwrap(),
                )
                .unwrap();

            let columns = table
                .get_top_columns_of_model(1, vec![1], &[true], 3, None, ratio)
                .unwrap();
            let ips = table
                .get_top_ip_addresses_of_model(1, &[1], 3, None, ratio, &[])
                .unwrap();
            for result in [columns, ips] {
                assert_eq!(result.len(), 1);
                assert_eq!(result[0].column_index, 0);
                let actual: Vec<_> = result[0]
                    .counts
                    .iter()
                    .map(|ec| (ec.value.clone(), ec.count))
                    .collect();
                let expected: Vec<_> = counts
                    .iter()
                    .enumerate()
                    .map(|(index, &count)| {
                        (
                            format!("192.0.2.{}", index + 1),
                            i64::try_from(count).unwrap(),
                        )
                    })
                    .collect();
                assert_eq!(actual, expected, "ratio {ratio:?}");
            }
        }
    }

    #[test]
    fn test_get_top_ip_addresses_of_model() {
        use structured::{ColumnStatistics, Description, Element, ElementCount, NLargestCount};

        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let model_id = 10;
        let cluster_id = 55;
        let column_index = 0;
        let batch_ts = crate::test::utc(2025, 1, 1, 0, 0, 0);

        let ip_counts = NLargestCount::new(
            3,
            vec![
                ElementCount {
                    value: Element::IpAddr("192.168.0.1".parse().unwrap()),
                    count: 30,
                },
                ElementCount {
                    value: Element::IpAddr("10.0.0.1".parse().unwrap()),
                    count: 20,
                },
                ElementCount {
                    value: Element::IpAddr("8.8.8.8".parse().unwrap()),
                    count: 10,
                },
            ],
            Some(Element::IpAddr("192.168.0.1".parse().unwrap())),
        );

        let stats = ColumnStatistics {
            description: Description::default(),
            n_largest_count: ip_counts.clone(),
        };

        table
            .insert_column_statistics(vec![(cluster_id, vec![stats])], model_id, batch_ts)
            .unwrap();

        let result = table
            .get_top_ip_addresses_of_model(
                model_id,
                &[cluster_id],
                2,
                Some(batch_ts),
                Some(1.0),
                &[],
            )
            .unwrap();

        // One cluster, one column, only top 2 returned
        assert_eq!(result.len(), 1); // one column
        let column_result = &result[0];
        assert_eq!(column_result.column_index, column_index);

        let values: Vec<_> = column_result
            .counts
            .iter()
            .map(|e| e.value.clone())
            .collect();

        assert_eq!(values.len(), 2);
        assert_eq!(values[0], "192.168.0.1");
        assert_eq!(values[1], "10.0.0.1");

        let counts: Vec<_> = column_result.counts.iter().map(|e| e.count).collect();
        assert_eq!(counts, vec![30, 20]);
    }

    /// Statistics of `counts`, from the most to the least frequent value.
    fn statistics(counts: &[(Element, usize)]) -> structured::ColumnStatistics {
        let elements = counts
            .iter()
            .map(|(value, count)| ElementCount {
                value: value.clone(),
                count: *count,
            })
            .collect();
        let mode = counts.first().map(|(value, _)| value.clone());
        structured::ColumnStatistics {
            description: Description::default(),
            n_largest_count: NLargestCount::new(counts.len(), elements, mode),
        }
    }

    fn address(text: &str) -> Element {
        Element::IpAddr(text.parse().unwrap())
    }

    /// The columns of a list with their values and counts.
    fn listed(columns: Vec<TopElementCountsByColumn>) -> Vec<(usize, Vec<(String, i64)>)> {
        columns
            .into_iter()
            .map(|column| {
                let counts = column.counts.into_iter().map(|ec| (ec.value, ec.count));
                (column.column_index, counts.collect())
            })
            .collect()
    }

    #[test]
    fn ip_addresses_are_listed_whatever_the_mode_of_their_column() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let dash = || Element::Text("-".into());
        let columns = vec![
            statistics(&[
                (dash(), 10),
                (address("192.0.2.1"), 3),
                (address("2001:db8::1"), 1),
            ]),
            statistics(&[(address("192.0.2.1"), 3), (dash(), 1)]),
            statistics(&[(Element::Binary(vec![0xff]), 5), (address("192.0.2.2"), 2)]),
            statistics(&[(dash(), 2), (Element::Text("192.0.2.1".into()), 1)]),
            statistics(&[(Element::Int(1), 2)]),
            statistics(&[(Element::Binary(vec![192, 0, 2, 1]), 2)]),
            statistics(&[]),
            statistics(&[(address("192.0.2.1"), 2), (address("192.0.2.2"), 1)]),
        ];
        let time = from_nanos(0).unwrap();
        table
            .insert_column_statistics(vec![(1, columns)], 1, time)
            .unwrap();

        let expected = [
            (0, vec![("192.0.2.1", 3), ("2001:db8::1", 1)]),
            (1, vec![("192.0.2.1", 3)]),
            (2, vec![("192.0.2.2", 2)]),
            (7, vec![("192.0.2.1", 2), ("192.0.2.2", 1)]),
        ]
        .map(|(index, counts)| {
            let counts = counts.into_iter().map(|(value, n)| (value.to_string(), n));
            (index, counts.collect::<Vec<_>>())
        });
        let of_cluster = table
            .get_top_ip_addresses_of_cluster(1, &[1], 5, &[])
            .unwrap();
        assert_eq!(listed(of_cluster), expected);
        for time in [None, Some(time)] {
            let of_model = table
                .get_top_ip_addresses_of_model(1, &[1], 5, time, None, &[])
                .unwrap();
            assert_eq!(listed(of_model), expected);
        }

        // The other lists still show every value.
        let all = table
            .get_top_columns_of_model(1, vec![1], &[true], 5, None, None)
            .unwrap();
        assert_eq!(listed(all)[0].1[0], ("-".to_string(), 10));
    }

    #[test]
    fn a_portion_of_the_ip_addresses_ignores_the_other_values() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let column = statistics(&[
            (Element::Text("-".into()), 90),
            (address("192.0.2.1"), 9),
            (address("192.0.2.2"), 1),
        ]);
        table
            .insert_column_statistics(vec![(1, vec![column])], 1, from_nanos(0).unwrap())
            .unwrap();
        for (portion, expected) in [(0.5, 1), (0.95, 2)] {
            let list = table
                .get_top_ip_addresses_of_model(1, &[1], 5, None, Some(portion), &[])
                .unwrap();
            assert_eq!(list[0].counts.len(), expected, "{portion}");
        }
    }

    #[test]
    fn counts_of_an_ip_address_are_summed_over_rounds_of_any_mode() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let dash = || Element::Text("-".into());
        for (round, column) in [
            statistics(&[(dash(), 10), (address("192.0.2.1"), 3)]),
            statistics(&[(address("192.0.2.1"), 4), (dash(), 1)]),
            statistics(&[(dash(), 7)]),
        ]
        .into_iter()
        .enumerate()
        {
            let time = from_nanos(i64::try_from(round).unwrap()).unwrap();
            table
                .insert_column_statistics(vec![(1, vec![column])], 1, time)
                .unwrap();
        }
        let expected = [(0, vec![("192.0.2.1".to_string(), 7)])];
        let of_cluster = table
            .get_top_ip_addresses_of_cluster(1, &[1], 5, &[])
            .unwrap();
        assert_eq!(listed(of_cluster), expected);
        let of_model = table
            .get_top_ip_addresses_of_model(1, &[1], 5, None, None, &[])
            .unwrap();
        assert_eq!(listed(of_model), expected);
    }

    // Reuse the statistics for normalization, portions and column type checks.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn textual_addresses_are_selected_normalized_and_summed() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let columns = || {
            vec![
                statistics(&[
                    (Element::Text("not an address".into()), 500),
                    (Element::Text("2001:0db8:0:0:0:0:0:1".into()), 9),
                    (Element::Enum("2001:db8::1".into()), 7),
                    (Element::Binary(b"2001:db8::1".to_vec()), 5),
                    (address("2001:db8::1"), 3),
                    (Element::Text("192.0.2.1".into()), 2),
                ]),
                statistics(&[
                    (Element::Enum("invalid".into()), 20),
                    (Element::Enum("192.0.2.2".into()), 10),
                ]),
                statistics(&[
                    (Element::Binary(vec![0xff]), 30),
                    (Element::Binary(b"192.0.2.3".to_vec()), 12),
                ]),
                statistics(&[
                    (Element::Text("192.0.2.4".into()), 40),
                    (Element::Enum("192.0.2.4".into()), 30),
                    (Element::Binary(b"192.0.2.4".to_vec()), 20),
                ]),
                statistics(&[(address("192.0.2.5"), 4)]),
                statistics(&[
                    (Element::Binary(vec![192, 0, 2, 1]), 8),
                    (Element::Binary(vec![0; 16]), 6),
                    (Element::Binary(vec![0xff]), 4),
                ]),
                statistics(&[(Element::Text("192.0.2.6".into()), 6)]),
            ]
        };
        for time in [0, 1] {
            table
                .insert_column_statistics(
                    vec![(1, columns()), (2, columns())],
                    1,
                    from_nanos(time).unwrap(),
                )
                .unwrap();
        }
        let expected = |factor: i64| {
            vec![
                (
                    0,
                    vec![
                        ("2001:db8::1".to_owned(), 24 * factor),
                        ("192.0.2.1".to_owned(), 2 * factor),
                    ],
                ),
                (1, vec![("192.0.2.2".to_owned(), 10 * factor)]),
                (2, vec![("192.0.2.3".to_owned(), 12 * factor)]),
                (4, vec![("192.0.2.5".to_owned(), 4 * factor)]),
                (6, vec![("192.0.2.6".to_owned(), 6 * factor)]),
            ]
        };
        let address_columns = &[0, 1, 2, 5, 6];
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_cluster(1, &[1], 10, address_columns)
                    .unwrap()
            ),
            expected(2)
        );
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_cluster(1, &[1, 2], 10, address_columns)
                    .unwrap()
            ),
            expected(4)
        );
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_model(1, &[1, 2], 10, None, None, address_columns)
                    .unwrap()
            ),
            expected(4)
        );
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_model(
                        1,
                        &[1, 2],
                        10,
                        Some(from_nanos(0).unwrap()),
                        None,
                        address_columns
                    )
                    .unwrap()
            ),
            expected(2)
        );
        let mut portion = expected(4);
        portion.first_mut().unwrap().1.truncate(1);
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_model(1, &[1, 2], 10, None, Some(0.5), address_columns)
                    .unwrap()
            ),
            portion
        );
        let typed_only = vec![
            (0, vec![("2001:db8::1".to_owned(), 12)]),
            (4, vec![("192.0.2.5".to_owned(), 16)]),
        ];
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_cluster(1, &[1, 2], 10, &[])
                    .unwrap()
            ),
            typed_only
        );
        assert_eq!(
            listed(
                table
                    .get_top_ip_addresses_of_model(1, &[1, 2], 10, None, None, &[])
                    .unwrap()
            ),
            typed_only
        );
        let types: Vec<_> = table
            .get_column_types_of_model(1)
            .unwrap()
            .into_iter()
            .map(|column| (column.column_index, column.data_type))
            .collect();
        let expected_types: Vec<_> = [(0, 5), (1, 2), (2, 7), (3, 4), (4, 5), (5, 7), (6, 4)]
            .into_iter()
            .map(|column| {
                let column = crate::StructuredColumnType::try_from(column).unwrap();
                (column.column_index, column.data_type)
            })
            .collect();
        assert_eq!(types, expected_types);
    }

    #[test]
    fn a_column_with_an_ip_address_is_one_of_ip_addresses() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let dash = || Element::Text("-".into());
        let columns = vec![
            statistics(&[(dash(), 10), (address("192.0.2.1"), 3)]),
            statistics(&[(address("192.0.2.1"), 3), (dash(), 1)]),
            statistics(&[(dash(), 2)]),
            statistics(&[(Element::Int(1), 2)]),
        ];
        table
            .insert_column_statistics(vec![(1, columns)], 1, from_nanos(0).unwrap())
            .unwrap();
        let expected = [(0, 5), (1, 5), (2, 4), (3, 1)].map(|column| {
            let column = crate::StructuredColumnType::try_from(column).unwrap();
            (column.column_index, column.data_type)
        });
        let types = table.get_column_types_of_model(1).unwrap();
        let types: Vec<_> = types
            .into_iter()
            .map(|column| (column.column_index, column.data_type))
            .collect();
        assert_eq!(types, expected);
    }

    #[test]
    fn test_remove_older_than() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let old_ts = crate::test::utc(2023, 1, 1, 0, 0, 0);
        let recent_ts = crate::test::utc(2025, 6, 1, 0, 0, 0);
        let cutoff = crate::test::utc(2024, 1, 1, 0, 0, 0);

        // Insert old stats
        let old_stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table
            .insert_column_statistics(old_stats, 1, old_ts)
            .unwrap();

        // Insert recent stats
        let recent_stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table
            .insert_column_statistics(recent_stats, 1, recent_ts)
            .unwrap();

        // Verify both exist
        let all: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(all.len(), 2);

        // Remove entries older than cutoff
        let removed = table.remove_older_than(cutoff).unwrap();
        assert_eq!(removed, 1);

        // Only recent entry should remain
        let remaining: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].batch_ts, to_nanos(recent_ts).unwrap());
    }

    #[test]
    fn test_remove_older_than_none_to_remove() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let recent_ts = crate::test::utc(2025, 6, 1, 0, 0, 0);
        let cutoff = crate::test::utc(2024, 1, 1, 0, 0, 0);

        let stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table.insert_column_statistics(stats, 1, recent_ts).unwrap();

        let removed = table.remove_older_than(cutoff).unwrap();
        assert_eq!(removed, 0);

        let remaining: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(remaining.len(), 1);
    }

    #[test]
    fn purge_counts_only_rows_removed_after_conflict() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();
        let old_ts = crate::test::utc(2020, 1, 1, 0, 0, 0);
        let stats = vec![(
            1,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table.insert_column_statistics(stats, 1, old_ts).unwrap();
        let key = table
            .map
            .db
            .iterator_cf(table.map.cf, rocksdb::IteratorMode::Start)
            .map(|entry| entry.unwrap().0.into_vec())
            .find(|key| !key.is_empty())
            .unwrap();
        PURGE_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |db, cf| {
                let winner = db.transaction();
                winner.delete_cf(cf, &key).unwrap();
                winner.commit().unwrap();
            }));
        });
        let cutoff = crate::test::utc(2021, 1, 1, 0, 0, 0);
        assert_eq!(table.remove_older_than(cutoff).unwrap(), 0);
        assert_eq!(table.remove_older_than(cutoff).unwrap(), 0);
    }

    #[test]
    fn test_purge_old_column_stats_no_config() {
        let (_permit, store) = setup_store();

        // Without retention config, purge returns None
        let result = store.purge_old_column_stats().unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_purge_old_column_stats_with_config() {
        let (_permit, store) = setup_store();

        // Set retention to 1 day
        let config = crate::RetentionConfig::new(1).unwrap();
        store.init_retention_config(&config).unwrap();

        let table = store.column_stats_map();

        // Insert old stats (well in the past)
        let old_ts = crate::test::utc(2020, 1, 1, 0, 0, 0);
        let old_stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table
            .insert_column_statistics(old_stats, 1, old_ts)
            .unwrap();

        // Insert recent stats (now)
        let recent_ts = jiff::Timestamp::now();
        let recent_stats = vec![(
            2u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table
            .insert_column_statistics(recent_stats, 1, recent_ts)
            .unwrap();

        // Purge should remove only old stats
        let removed = store.purge_old_column_stats().unwrap();
        assert_eq!(removed, Some(1));

        // Only recent entry should remain
        let remaining: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(remaining.len(), 1);
    }

    #[test]
    fn test_remove_older_than_exact_cutoff_boundary() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        let cutoff = crate::test::utc(2024, 1, 1, 0, 0, 0);
        let just_before = cutoff
            .checked_sub(jiff::SignedDuration::from_nanos(1))
            .unwrap();
        let at_cutoff = cutoff;
        let just_after = cutoff
            .checked_add(jiff::SignedDuration::from_nanos(1))
            .unwrap();

        for (model_id, ts) in [(1u32, just_before), (2, at_cutoff), (3, just_after)] {
            let stats = vec![(
                1u32,
                vec![structured::ColumnStatistics {
                    description: Description::default(),
                    n_largest_count: NLargestCount::default(),
                }],
            )];
            table.insert_column_statistics(stats, model_id, ts).unwrap();
        }

        // `remove_older_than` is strictly less than: only `just_before` removed.
        let removed = table.remove_older_than(cutoff).unwrap();
        assert_eq!(removed, 1);

        let remaining: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let mut remaining_ts: Vec<_> = remaining.iter().map(|s| s.batch_ts).collect();
        remaining_ts.sort_unstable();
        assert_eq!(
            remaining_ts,
            vec![to_nanos(at_cutoff).unwrap(), to_nanos(just_after).unwrap()]
        );
    }

    #[test]
    fn test_remove_older_than_large_batched_deletion() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        // Insert more entries than the internal batch size (1024) to exercise
        // the bounded-batch code path.
        let old_ts = crate::test::utc(2023, 1, 1, 0, 0, 0);
        let recent_ts = crate::test::utc(2025, 6, 1, 0, 0, 0);
        let cutoff = crate::test::utc(2024, 1, 1, 0, 0, 0);

        let old_count = 2500u32;
        let recent_count = 5u32;

        for model_id in 0..old_count {
            let stats = vec![(
                1u32,
                vec![structured::ColumnStatistics {
                    description: Description::default(),
                    n_largest_count: NLargestCount::default(),
                }],
            )];
            table
                .insert_column_statistics(stats, model_id, old_ts)
                .unwrap();
        }
        for model_id in old_count..(old_count + recent_count) {
            let stats = vec![(
                1u32,
                vec![structured::ColumnStatistics {
                    description: Description::default(),
                    n_largest_count: NLargestCount::default(),
                }],
            )];
            table
                .insert_column_statistics(stats, model_id, recent_ts)
                .unwrap();
        }

        let removed = table.remove_older_than(cutoff).unwrap();
        assert_eq!(removed, old_count as usize);

        let remaining: Vec<_> = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(remaining.len(), recent_count as usize);
        for stats in &remaining {
            assert_eq!(stats.batch_ts, to_nanos(recent_ts).unwrap());
        }
    }

    #[test]
    fn test_purge_old_column_stats_reconfigure() {
        let (_permit, store) = setup_store();
        let table = store.column_stats_map();

        // Insert a single aged entry.
        let old_ts = jiff::Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_hours(30 * 24))
            .unwrap();
        let stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table.insert_column_statistics(stats, 1, old_ts).unwrap();

        // With no retention configured, purge is a no-op.
        assert!(store.purge_old_column_stats().unwrap().is_none());
        assert_eq!(
            table
                .iter(Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap()
                .len(),
            1
        );

        // Configure a long retention: the entry is still within the window.
        let long = crate::RetentionConfig::new(365).unwrap();
        store.init_retention_config(&long).unwrap();
        assert_eq!(store.purge_old_column_stats().unwrap(), Some(0));
        assert_eq!(
            table
                .iter(Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap()
                .len(),
            1
        );

        // Shorten retention: the entry now falls outside the window.
        let update = crate::RetentionConfigUpdate {
            period_in_days: Some(1),
        };
        store.update_retention_config(&long, &update).unwrap();
        assert_eq!(store.purge_old_column_stats().unwrap(), Some(1));
        assert_eq!(
            table
                .iter(Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            Vec::new()
        );

        // Re-insert and then clear retention: purge becomes a no-op again.
        let stats = vec![(
            1u32,
            vec![structured::ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }],
        )];
        table.insert_column_statistics(stats, 1, old_ts).unwrap();
        store.clear_retention_config().unwrap();
        assert!(store.purge_old_column_stats().unwrap().is_none());
        assert_eq!(
            table
                .iter(Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .unwrap()
                .len(),
            1
        );
    }

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    /// Baseline tests for the `column_stats` timestamp contract between the
    /// public `jiff::Timestamp` API and the stored big-endian `i64`
    /// nanosecond key layout.
    mod timestamp_contract {
        use rocksdb::Direction;
        use structured::{ColumnStatistics, Description, Element, ElementCount, NLargestCount};

        use super::*;
        use crate::Table;

        const BATCH_TS_KEY_OFFSET: usize = size_of::<u32>() + size_of::<u32>();

        fn default_column_statistics() -> ColumnStatistics {
            ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::default(),
            }
        }

        fn timestamp_bytes_in_key(key: &[u8]) -> &[u8] {
            &key[BATCH_TS_KEY_OFFSET..BATCH_TS_KEY_OFFSET + size_of::<i64>()]
        }

        fn ordered_unique_batch_ts(
            table: &Table<'_, ColumnStats>,
            model_id: u32,
            cluster_id: u32,
            direction: Direction,
            from: Option<&[u8]>,
        ) -> Vec<i64> {
            let mut prefix = model_id.to_be_bytes().to_vec();
            prefix.extend(cluster_id.to_be_bytes());

            let mut ordered = Vec::new();
            for result in table.prefix_iter(direction, from, &prefix) {
                let stats = result.expect("prefix iteration succeeds");
                if ordered.last() != Some(&stats.batch_ts) {
                    ordered.push(stats.batch_ts);
                }
            }
            ordered
        }

        #[test]
        fn timestamp_range_and_leap_second() {
            let minimum = crate::test::utc_nano(1677, 9, 21, 0, 12, 43, 145_224_192);
            let maximum = crate::test::utc_nano(2262, 4, 11, 23, 47, 16, 854_775_807);
            assert_eq!(to_nanos(minimum).unwrap(), i64::MIN);
            assert_eq!(to_nanos(maximum).unwrap(), i64::MAX);
            assert_eq!(
                to_nanos(
                    minimum
                        .checked_add(jiff::SignedDuration::from_nanos(1))
                        .unwrap()
                )
                .unwrap(),
                i64::MIN + 1
            );
            assert!(
                to_nanos(
                    minimum
                        .checked_sub(jiff::SignedDuration::from_nanos(1))
                        .unwrap()
                )
                .is_err()
            );
            assert!(
                to_nanos(
                    maximum
                        .checked_add(jiff::SignedDuration::from_nanos(1))
                        .unwrap()
                )
                .is_err()
            );
            // jiff has no leap seconds: `:60` reads as the second before it.
            let leap_second: jiff::Timestamp = "2016-12-31T23:59:60.5Z".parse().unwrap();
            assert_eq!(to_nanos(leap_second).unwrap(), 1_483_228_799_500_000_000);
        }

        #[test]
        fn invalid_timestamps_return_errors_on_empty_table() {
            let (_permit, store) = setup_store();
            let table = store.column_stats_map();
            let model_id = 7;
            let cluster_id = 11;
            let present = crate::test::utc(2026, 10, 7, 0, 0, 0);

            for year in [1600, 3000] {
                let invalid = crate::test::utc(year, 1, 1, 0, 0, 0);
                assert!(
                    table
                        .insert_column_statistics(
                            vec![(cluster_id, vec![default_column_statistics()])],
                            model_id,
                            invalid
                        )
                        .is_err()
                );
                assert!(table.iter(Direction::Forward, None).next().is_none());
                assert!(
                    table
                        .get_column_statistics(model_id, cluster_id, vec![present, invalid])
                        .is_err()
                );
                assert!(
                    table
                        .get_top_columns_of_model(
                            model_id,
                            vec![cluster_id],
                            &[true],
                            10,
                            Some(invalid),
                            None,
                        )
                        .is_err()
                );
                assert!(
                    table
                        .get_top_multimaps_of_model(
                            model_id,
                            vec![cluster_id],
                            (&[true], &[true]),
                            10,
                            0,
                            Some(invalid),
                        )
                        .is_err()
                );
                assert!(
                    table
                        .get_top_ip_addresses_of_model(
                            model_id,
                            &[cluster_id],
                            10,
                            Some(invalid),
                            None,
                            &[]
                        )
                        .is_err()
                );
                assert!(
                    table
                        .load_rounds_by_cluster(
                            model_id,
                            cluster_id,
                            &Some(invalid),
                            &None,
                            true,
                            10
                        )
                        .is_err()
                );
                assert!(
                    table
                        .load_rounds_by_cluster(
                            model_id,
                            cluster_id,
                            &None,
                            &Some(invalid),
                            false,
                            10
                        )
                        .is_err()
                );
                assert!(table.remove_older_than(invalid).is_err());
            }
        }

        #[test]
        fn requested_times_preserve_order_duplicates_and_error_precedence() {
            let (_permit, store) = setup_store();
            let table = store.column_stats_map();
            let model_id = 7;
            let cluster_id = 11;
            let first = crate::test::utc(2026, 10, 7, 0, 0, 0);
            let second = crate::test::utc(2026, 10, 8, 0, 0, 0);
            let invalid = crate::test::utc(3000, 1, 1, 0, 0, 0);

            for time in [first, second] {
                table
                    .insert_column_statistics(
                        vec![(cluster_id, vec![default_column_statistics()])],
                        model_id,
                        time,
                    )
                    .unwrap();
            }
            let requested = vec![second, first, second];
            let statistics = table
                .get_column_statistics(model_id, cluster_id, requested.clone())
                .unwrap();
            assert_eq!(
                statistics
                    .iter()
                    .map(|stats| stats.batch_ts)
                    .collect::<Vec<_>>(),
                requested
            );

            let key = Key {
                model_id,
                cluster_id,
                batch_ts: to_nanos(first).unwrap(),
                column_index: 0,
            };
            table.map.delete(&key.to_bytes()).unwrap();
            table
                .map
                .insert(&key.to_bytes(), b"invalid statistics")
                .unwrap();
            assert!(
                table
                    .get_column_statistics(model_id, cluster_id, vec![first])
                    .is_err()
            );
            let error = table
                .get_column_statistics(model_id, cluster_id, vec![first, invalid])
                .err()
                .unwrap();
            assert_eq!(
                error.to_string(),
                to_nanos(invalid).unwrap_err().to_string()
            );
        }

        #[test]
        fn invalid_timestamps_preserve_stored_statistics() {
            let (_permit, store) = setup_store();
            let table = store.column_stats_map();
            let model_id = 7;
            let cluster_id = 11;
            let present = crate::test::utc(2026, 10, 7, 0, 0, 0);

            table
                .insert_column_statistics(
                    vec![(cluster_id, vec![default_column_statistics()])],
                    model_id,
                    present,
                )
                .unwrap();
            for year in [1600, 3000] {
                let invalid = crate::test::utc(year, 1, 1, 0, 0, 0);
                assert!(
                    table
                        .insert_column_statistics(
                            vec![(cluster_id, vec![default_column_statistics()])],
                            model_id,
                            invalid
                        )
                        .is_err()
                );
                assert!(table.remove_older_than(invalid).is_err());
                let remaining = table
                    .get_column_statistics(model_id, cluster_id, vec![])
                    .unwrap();
                assert_eq!(remaining.len(), 1);
                assert_eq!(remaining[0].batch_ts, present);
            }
            assert_eq!(
                table
                    .get_top_columns_of_model(model_id, vec![], &[], 10, None, None)
                    .unwrap()
                    .len(),
                0
            );
            assert!(
                table
                    .get_top_multimaps_of_model(model_id, vec![], (&[], &[]), 10, 0, None)
                    .unwrap()
                    .is_empty()
            );
            assert!(
                table
                    .get_top_ip_addresses_of_model(model_id, &[], 10, None, None, &[])
                    .unwrap()
                    .is_empty()
            );
        }

        #[test]
        fn test_key_bytes_for_timestamp() {
            let epoch = crate::test::utc(1970, 1, 1, 0, 0, 0);
            let leap_second = crate::test::utc_nano(2000, 2, 29, 12, 34, 56, 123_456_789);
            let pre_epoch = crate::test::utc_nano(1969, 12, 31, 23, 59, 59, 999_999_999);

            let cases = [
                (epoch, 0_i64),
                (leap_second, to_nanos(leap_second).unwrap()),
                (pre_epoch, -1_i64),
            ];

            for (timestamp, expected_nanos) in cases {
                assert_eq!(to_nanos(timestamp).unwrap(), expected_nanos);
                assert_eq!(from_nanos(expected_nanos).unwrap(), timestamp);

                let key = Key {
                    model_id: 7,
                    cluster_id: 11,
                    batch_ts: expected_nanos,
                    column_index: 3,
                };
                let bytes = key.to_bytes();
                assert_eq!(
                    timestamp_bytes_in_key(&bytes),
                    expected_nanos.to_be_bytes(),
                    "batch_ts must be big-endian i64 nanoseconds at offset {BATCH_TS_KEY_OFFSET}"
                );

                let parsed = Key::from_be_bytes(&bytes).unwrap();
                assert_eq!(parsed.batch_ts, expected_nanos);
            }
        }

        #[test]
        fn test_key_bytes_for_timestamp_in_database() {
            let (_permit, store) = super::setup_store();
            let table = store.column_stats_map();

            let model_id = 42;
            let cluster_id = 99;
            let timestamp = crate::test::utc_nano(2000, 2, 29, 12, 34, 56, 123_456_789);
            let expected_nanos = to_nanos(timestamp).unwrap();

            table
                .insert_column_statistics(
                    vec![(cluster_id, vec![default_column_statistics()])],
                    model_id,
                    timestamp,
                )
                .unwrap();

            let stored = table
                .get(expected_nanos, model_id, cluster_id)
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(stored.batch_ts, expected_nanos);
            assert_eq!(
                timestamp_bytes_in_key(&stored.unique_key()),
                expected_nanos.to_be_bytes()
            );
        }

        #[test]
        fn test_seek_ordering_by_timestamp() {
            let (_permit, store) = super::setup_store();
            let table = store.column_stats_map();

            let model_id = 5;
            let cluster_id = 17;
            let pre_epoch = crate::test::utc_nano(1969, 12, 31, 23, 59, 59, 999_999_999);
            let epoch = crate::test::utc(1970, 1, 1, 0, 0, 0);
            let leap_second = crate::test::utc_nano(2000, 2, 29, 12, 34, 56, 123_456_789);

            // Insert out of chronological order to prove ordering comes from key bytes.
            for timestamp in [leap_second, pre_epoch, epoch] {
                table
                    .insert_column_statistics(
                        vec![(cluster_id, vec![default_column_statistics()])],
                        model_id,
                        timestamp,
                    )
                    .unwrap();
            }

            let epoch_nanos = to_nanos(epoch).unwrap();
            let leap_nanos = to_nanos(leap_second).unwrap();
            let pre_epoch_nanos = to_nanos(pre_epoch).unwrap();

            // RocksDB orders keys by unsigned byte comparison. Big-endian `i64`
            // nanoseconds therefore sort non-negative timestamps before negative
            // ones, which differs from numeric `i64` ordering when pre-1970
            // timestamps are present.
            let forward =
                ordered_unique_batch_ts(&table, model_id, cluster_id, Direction::Forward, None);
            assert_eq!(forward, vec![epoch_nanos, leap_nanos, pre_epoch_nanos]);
            let mut numeric_order = [epoch_nanos, leap_nanos, pre_epoch_nanos];
            numeric_order.sort_unstable();
            assert_ne!(
                forward, numeric_order,
                "forward iteration must follow key-byte order, not numeric i64 order"
            );

            let reverse =
                ordered_unique_batch_ts(&table, model_id, cluster_id, Direction::Reverse, None);
            assert_eq!(reverse, vec![pre_epoch_nanos, leap_nanos, epoch_nanos]);
        }

        #[test]
        fn test_load_rounds_by_cluster_seek_post_epoch() {
            let (_permit, store) = super::setup_store();
            let table = store.column_stats_map();

            let model_id = 6;
            let cluster_id = 21;
            let batch_a = crate::test::utc(2020, 1, 1, 0, 0, 0);
            let batch_b = crate::test::utc_nano(2021, 6, 15, 12, 0, 0, 500);
            let batch_c = crate::test::utc_nano(2022, 12, 31, 23, 59, 59, 999_999_999);

            for timestamp in [batch_c, batch_a, batch_b] {
                table
                    .insert_column_statistics(
                        vec![(cluster_id, vec![default_column_statistics()])],
                        model_id,
                        timestamp,
                    )
                    .unwrap();
            }

            let forward =
                ordered_unique_batch_ts(&table, model_id, cluster_id, Direction::Forward, None);
            let expected = vec![
                to_nanos(batch_a).unwrap(),
                to_nanos(batch_b).unwrap(),
                to_nanos(batch_c).unwrap(),
            ];
            assert_eq!(forward, expected);

            let (_, all_rounds) = table
                .load_rounds_by_cluster(model_id, cluster_id, &None, &None, true, 10)
                .unwrap();
            assert_eq!(all_rounds, vec![batch_a, batch_b, batch_c]);

            // Forward pagination with `after` is an exclusive lower bound.
            let (_, rounds_after_b) = table
                .load_rounds_by_cluster(model_id, cluster_id, &Some(batch_b), &None, true, 10)
                .unwrap();
            assert_eq!(rounds_after_b, vec![batch_c]);

            // Reverse pagination with `before` is an exclusive upper bound.
            let (_, rounds_before_b) = table
                .load_rounds_by_cluster(model_id, cluster_id, &None, &Some(batch_b), false, 10)
                .unwrap();
            assert_eq!(rounds_before_b, vec![batch_a]);

            // A full-key seek including `model_id` honors timestamp order.
            let mut full_seek_key = model_id.to_be_bytes().to_vec();
            full_seek_key.extend(cluster_id.to_be_bytes());
            full_seek_key.extend(to_nanos(batch_b).unwrap().to_be_bytes());
            let forward_from_b = ordered_unique_batch_ts(
                &table,
                model_id,
                cluster_id,
                Direction::Forward,
                Some(&full_seek_key),
            );
            assert_eq!(
                forward_from_b,
                vec![to_nanos(batch_b).unwrap(), to_nanos(batch_c).unwrap()]
            );
        }

        #[test]
        fn test_batch_ts_roundtrip() {
            let (_permit, store) = super::setup_store();
            let table = store.column_stats_map();

            let model_id = 3;
            let cluster_id = 8;
            let timestamp = crate::test::utc_nano(2000, 2, 29, 12, 34, 56, 123_456_789);

            table
                .insert_column_statistics(
                    vec![(cluster_id, vec![default_column_statistics()])],
                    model_id,
                    timestamp,
                )
                .unwrap();

            let stats = table
                .get_column_statistics(model_id, cluster_id, vec![timestamp])
                .unwrap();
            assert_eq!(stats.len(), 1);
            assert_eq!(stats[0].batch_ts, timestamp);
            assert_eq!(
                to_nanos(stats[0].batch_ts).unwrap(),
                to_nanos(timestamp).unwrap()
            );

            let all_stats = table
                .get_column_statistics(model_id, cluster_id, vec![])
                .unwrap();
            assert_eq!(all_stats.len(), 1);
            assert_eq!(all_stats[0].batch_ts, timestamp);
        }

        #[test]
        fn test_structured_element_datetime() {
            let (_permit, store) = super::setup_store();
            let table = store.column_stats_map();

            let model_id = 12;
            let cluster_id = 4;
            let batch_ts = crate::test::utc_nano(2024, 6, 15, 10, 30, 45, 123_000_000);
            let jiff_dt = structured::DateTime::new(2024, 6, 15, 10, 30, 45, 123_000_000).unwrap();
            let element = Element::DateTime(jiff_dt);

            let statistics = ColumnStatistics {
                description: Description::default(),
                n_largest_count: NLargestCount::new(
                    1,
                    vec![ElementCount {
                        value: element.clone(),
                        count: 1,
                    }],
                    Some(element.clone()),
                ),
            };

            table
                .insert_column_statistics(vec![(cluster_id, vec![statistics])], model_id, batch_ts)
                .unwrap();

            let stats = table
                .get_column_statistics(model_id, cluster_id, vec![batch_ts])
                .unwrap();
            assert_eq!(stats.len(), 1);
            match stats[0].column_stats.n_largest_count.mode().as_ref() {
                Some(Element::DateTime(dt)) => assert_eq!(*dt, jiff_dt),
                other => panic!("expected DateTime mode, got {other:?}"),
            }
            let top_n = stats[0].column_stats.n_largest_count.top_n();
            assert_eq!(top_n.len(), 1);
            match &top_n[0].value {
                Element::DateTime(dt) => assert_eq!(*dt, jiff_dt),
                other => panic!("expected DateTime value, got {other:?}"),
            }
        }
    }
}
