//! The `customer network changes` table.
//!
//! A row holds the times at which the counted addresses of one network of one
//! customer changed. Its key is the customer ID in big-endian byte order
//! followed by the network name, so the rows of a customer are those with its
//! ID as their prefix. [`OwnedNetworkTable`](super::OwnedNetworkTable) describes
//! what is recorded, and is the only one that writes here.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
};

use anyhow::{Context, Result};
use jiff::{SignedDuration, Timestamp};
use rocksdb::{Direction, IteratorMode, OptimisticTransactionDB, Transaction};

use super::{
    ByFamily, Family, OwnedNetwork, decide_all, entries, is_internal_type, merge_runs, overlaps,
    subtract,
};
use crate::{
    EXCLUSIVE, Map,
    timestamp::{from_i64_nanos, saturating_i64_nanos},
};

/// How long a time is kept: a write drops every time of its customer that is
/// older.
const RETENTION: SignedDuration = SignedDuration::from_hours(100 * 24);

/// The length of the customer ID a key starts with.
const CUSTOMER_LEN: usize = size_of::<u32>();

type Txn<'d> = Transaction<'d, OptimisticTransactionDB>;

/// Addresses of one family as runs, each its first and its last address. They
/// are sorted and neither overlap nor touch.
type Runs = Vec<(u128, u128)>;

/// The `customer network changes` table.
///
/// The value of a row is a list of signed 64-bit Unix-epoch nanoseconds, in the
/// order in which the times were recorded. It is never empty.
#[derive(Clone)]
pub(super) struct ChangeTable<'d> {
    map: Map<'d>,
}

impl<'d> ChangeTable<'d> {
    /// Opens the `customer network changes` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, crate::tables::CUSTOMER_NETWORK_CHANGES).map(|map| Self { map })
    }

    /// Drops the times of the customer `customer_id` that are too old at
    /// `time`, and then records `time` for each network whose counted addresses
    /// change when its networks are no longer `before` but `after`.
    ///
    /// The caller must have read the networks of the customer for update in
    /// `txn`, so that two calls for one customer always conflict.
    pub(super) fn record(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        before: &[OwnedNetwork],
        after: &[OwnedNetwork],
        time: Timestamp,
    ) -> Result<()> {
        let oldest = saturating_i64_nanos(time.saturating_sub(RETENTION)?);
        // The times by name, of the rows that are stored and those to add.
        let mut rows = BTreeMap::new();
        let mut dirty = BTreeSet::new();
        for key in self.keys(txn, customer_id)? {
            // Read for update, so that a concurrent deletion of the row conflicts.
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .with_context(|| read_error(customer_id))?
            else {
                continue;
            };
            let mut times = decode(customer_id, &value)?;
            let stored = times.len();
            times.retain(|time| *time >= oldest);
            if times.len() != stored {
                dirty.insert(key.clone());
            }
            rows.insert(key, times);
        }

        for (name, change) in changes(before, after) {
            let key = key(customer_id, name);
            let has_time = rows.get(&key).is_some_and(|times| !times.is_empty());
            if change == Change::Changed || has_time {
                rows.entry(key.clone())
                    .or_default()
                    .push(saturating_i64_nanos(time));
                dirty.insert(key);
            }
        }

        for key in dirty {
            match rows.get(&key) {
                Some(times) if !times.is_empty() => {
                    let value = crate::tables::serialize(times)
                        .context("failed to serialize network changes")?;
                    txn.put_cf(self.map.cf, &key, value)
                }
                _ => txn.delete_cf(self.map.cf, &key),
            }
            .with_context(|| {
                format!("failed to write network changes of customer {customer_id}")
            })?;
        }
        Ok(())
    }

    /// Returns the latest time in `range` recorded for the network `name` of
    /// the customer `customer_id`.
    pub(super) fn last(
        &self,
        customer_id: u32,
        name: &str,
        range: &Range<Timestamp>,
    ) -> Result<Option<Timestamp>> {
        let key = key(customer_id, name);
        let value = self
            .map
            .get(&key)
            .with_context(|| read_error(customer_id))?;
        let Some(value) = value else {
            return Ok(None);
        };
        let mut last = None;
        for nanos in decode(customer_id, value.as_ref())? {
            let time = from_i64_nanos(nanos)?;
            if range.contains(&time) {
                last = last.max(Some(time));
            }
        }
        Ok(last)
    }

    /// Deletes every row of the customer `customer_id` within `txn`.
    pub(super) fn remove_all(&self, txn: &Txn<'_>, customer_id: u32) -> Result<()> {
        for key in self.keys(txn, customer_id)? {
            txn.delete_cf(self.map.cf, &key).with_context(|| {
                format!("failed to delete network changes of customer {customer_id}")
            })?;
        }
        Ok(())
    }

    /// Returns the keys of the rows of the customer `customer_id`.
    fn keys(&self, txn: &Txn<'_>, customer_id: u32) -> Result<Vec<Vec<u8>>> {
        let prefix = customer_id.to_be_bytes();
        let mut keys = Vec::new();
        for row in txn.iterator_cf(self.map.cf, IteratorMode::From(&prefix, Direction::Forward)) {
            let (key, _) = row.with_context(|| read_error(customer_id))?;
            if !key.starts_with(&prefix) {
                break;
            }
            keys.push(key.into_vec());
        }
        Ok(keys)
    }
}

/// Returns the key of the row of the network `name` of the customer
/// `customer_id`.
fn key(customer_id: u32, name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(CUSTOMER_LEN + name.len());
    key.extend_from_slice(&customer_id.to_be_bytes());
    key.extend_from_slice(name.as_bytes());
    key
}

fn read_error(customer_id: u32) -> String {
    format!("failed to read network changes of customer {customer_id}")
}

/// Decodes the times of a row of the customer `customer_id`.
fn decode(customer_id: u32, value: &[u8]) -> Result<Vec<i64>> {
    crate::tables::deserialize(value)
        .with_context(|| format!("failed to decode network changes of customer {customer_id}"))
}

/// What a write does to the counted addresses of a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// It had none and now has some.
    Registered,
    /// It had some and now has others, or none.
    Changed,
}

/// Returns the name of each network whose counted addresses differ between
/// `before` and `after`, two sets of networks of one customer.
///
/// It takes O(n log n) for n entries in both: the addresses are kept as runs,
/// and each run is looked up in, or merged with, sorted ones.
fn changes<'a>(before: &'a [OwnedNetwork], after: &'a [OwnedNetwork]) -> Vec<(&'a str, Change)> {
    if before == after {
        return Vec::new();
    }
    let before = Counted::new(before);
    let after = Counted::new(after);
    let lost = without(&before.internal, &after.internal);
    let gained = without(&after.internal, &before.internal);
    let none = ByFamily::default();
    let names: BTreeSet<&str> = before
        .ranges
        .keys()
        .chain(after.ranges.keys())
        .copied()
        .collect();
    names
        .into_iter()
        .filter_map(|name| {
            let old = before.ranges.get(name).unwrap_or(&none);
            let new = after.ranges.get(name).unwrap_or(&none);
            if !overlap(old, &before.internal) {
                return overlap(new, &after.internal).then_some((name, Change::Registered));
            }
            // An address is counted only on one side if it is in the ranges of
            // only one side and internal there, or in the ranges of a side and
            // internal only there. The internal addresses are the same for every
            // network, so what differs in them is computed once.
            let changed = overlap(old, &lost)
                || overlap(new, &gained)
                || overlap(&without(old, new), &before.internal)
                || overlap(&without(new, old), &after.internal);
            changed.then_some((name, Change::Changed))
        })
        .collect()
}

/// What the counted addresses of the networks of a customer follow from: those
/// of a network are the ones in both its ranges and `internal`.
struct Counted<'a> {
    /// The addresses internal to the customer.
    internal: ByFamily<Runs>,
    /// The ranges of each `Intranet` or `Gateway` network, by its name. No other
    /// network has counted addresses.
    ranges: HashMap<&'a str, ByFamily<Runs>>,
}

impl<'a> Counted<'a> {
    fn new(networks: &'a [OwnedNetwork]) -> Self {
        let decisions = decide_all(networks);
        let ranges = networks
            .iter()
            .filter(|network| is_internal_type(network.network_type))
            .map(|network| (network.name.as_str(), ranges(network)))
            .collect();
        Self {
            internal: ByFamily {
                v4: decisions.v4.internal,
                v6: decisions.v6.internal,
            },
            ranges,
        }
    }
}

/// Returns the addresses in the ranges of `network`.
fn ranges(network: &OwnedNetwork) -> ByFamily<Runs> {
    let mut spans = ByFamily::<Runs>::default();
    for (span, _) in entries(&network.group) {
        spans.get_mut(span.family).push((span.start, span.end));
    }
    spans.v4.sort_unstable();
    spans.v6.sort_unstable();
    ByFamily {
        v4: merge_runs(&spans.v4),
        v6: merge_runs(&spans.v6),
    }
}

/// Returns the addresses in `a` but not in `b`.
fn without(a: &ByFamily<Runs>, b: &ByFamily<Runs>) -> ByFamily<Runs> {
    ByFamily {
        v4: subtract(&a.v4, &b.v4),
        v6: subtract(&a.v6, &b.v6),
    }
}

/// Returns whether an address is in both `runs` and `others`.
fn overlap(runs: &ByFamily<Runs>, others: &ByFamily<Runs>) -> bool {
    [Family::V4, Family::V6].into_iter().any(|family| {
        let others = others.get(family);
        runs.get(family)
            .iter()
            .any(|&(start, end)| overlaps(others, start, end))
    })
}

#[cfg(test)]
mod tests;
