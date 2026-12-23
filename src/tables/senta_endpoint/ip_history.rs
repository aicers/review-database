//! The IP address periods observed in `senta` endpoint status reports.

use std::{collections::BTreeSet, net::IpAddr};

use anyhow::{Context, Result};
use rocksdb::{OptimisticTransactionDB, WriteBatchWithTransaction};
use uuid::Uuid;

use super::{KeyReader, KeyWriter, Row, Rows};

const MERGE_GAP: i64 = 15 * 60 * 1_000_000_000;
const LOOKUP_MARGIN: i64 = 5 * 60 * 1_000_000_000;

/// Returns the period to store, as its first and last seen times, for an
/// address reported at `seen_at` whose period with the greatest last seen is
/// `latest`: that one extended if `seen_at` is at most fifteen minutes later,
/// else a new one; `None` if `seen_at` is not after its last seen.
pub(in crate::tables) fn next_period(
    latest: Option<(i64, i64)>,
    seen_at: i64,
) -> Option<(i64, i64)> {
    match latest {
        Some((_, last)) if seen_at <= last => None,
        Some((first, last)) if seen_at <= last.saturating_add(MERGE_GAP) => Some((first, seen_at)),
        _ => Some((seen_at, seen_at)),
    }
}

/// A period during which an endpoint reported an IP address without a gap
/// longer than fifteen minutes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentaEndpointIpHistory {
    /// The customer of the endpoint when the address was reported.
    pub customer_id: u32,
    /// The endpoint that reported the address.
    pub endpoint_id: Uuid,
    /// The reported IP address.
    pub ip: IpAddr,
    /// The first observation, in nanoseconds since the Unix epoch.
    pub first_seen: i64,
    /// The latest observation, in nanoseconds since the Unix epoch.
    pub last_seen: i64,
}

impl SentaEndpointIpHistory {
    /// Returns the key prefix of the periods of `ip` of the customer.
    pub(crate) fn address_prefix(customer_id: u32, ip: IpAddr) -> Vec<u8> {
        KeyWriter::default().u32(customer_id).ip(ip).finish()
    }

    /// Decodes a row of the history table.
    pub(crate) fn decode_row(key: &[u8], value: &[u8]) -> Result<Self> {
        Self::decode(key, value)
    }

    /// Returns whether the period, with a five-minute margin on both sides,
    /// shares a time with the one from `first` to `last`, both included.
    pub(crate) fn overlaps(&self, first: i64, last: i64) -> bool {
        self.overlaps_with_margin(first, last, LOOKUP_MARGIN)
    }

    /// Returns whether the period, with `margin` nanoseconds on both sides,
    /// shares a time with the one from `first` to `last`, both included.
    fn overlaps_with_margin(&self, first: i64, last: i64, margin: i64) -> bool {
        self.first_seen.saturating_sub(margin) <= last
            && first <= self.last_seen.saturating_add(margin)
    }
}

impl Row for SentaEndpointIpHistory {
    const TABLE: &'static str = crate::tables::SENTA_ENDPOINT_IP_HISTORY;

    fn key(&self) -> Vec<u8> {
        // Customer and IP lead the key so lookups cannot scan unrelated rows.
        KeyWriter::default()
            .u32(self.customer_id)
            .ip(self.ip)
            .uuid(self.endpoint_id)
            .i64(self.first_seen)
            .finish()
    }

    fn value(&self) -> Result<Vec<u8>> {
        crate::tables::serialize(&self.last_seen)
    }

    fn decode(key: &[u8], value: &[u8]) -> Result<Self> {
        let mut reader = KeyReader::new(key);
        let customer_id = reader.u32()?;
        let ip = reader.ip()?;
        let endpoint_id = reader.uuid()?;
        let first_seen = reader.i64()?;
        reader.finish()?;
        Ok(Self {
            customer_id,
            endpoint_id,
            ip,
            first_seen,
            last_seen: crate::tables::deserialize(value)?,
        })
    }
}

/// The IP history table, ordered by customer, IP, endpoint and first seen.
#[derive(Clone)]
pub struct SentaEndpointIpHistoryTable<'d> {
    rows: Rows<'d, SentaEndpointIpHistory>,
}

impl<'d> SentaEndpointIpHistoryTable<'d> {
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Rows::open(db).map(|rows| Self { rows })
    }

    /// Records the distinct addresses in one status report atomically.
    ///
    /// Extends the period with the greatest last seen if `seen_at` is at most
    /// fifteen minutes later, keeping its first seen and never reducing its
    /// last seen. Otherwise creates a period. Absent addresses are untouched.
    /// Callers must serialize writes for the same endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, decoding or writing the endpoint's history fails.
    pub fn record(
        &self,
        customer_id: u32,
        endpoint_id: Uuid,
        addresses: &[IpAddr],
        seen_at: i64,
    ) -> Result<()> {
        let addresses: BTreeSet<_> = addresses.iter().copied().collect();
        if addresses.is_empty() {
            return Ok(());
        }
        let mut batch = WriteBatchWithTransaction::<true>::default();
        for ip in addresses {
            let prefix = KeyWriter::default()
                .u32(customer_id)
                .ip(ip)
                .uuid(endpoint_id)
                .finish();
            let mut latest: Option<SentaEndpointIpHistory> = None;
            for row in self.rows.iter(&prefix) {
                let row = row?;
                if latest
                    .as_ref()
                    .is_none_or(|old| row.last_seen > old.last_seen)
                {
                    latest = Some(row);
                }
            }
            let latest = latest.map(|row| (row.first_seen, row.last_seen));
            let Some((first_seen, last_seen)) = next_period(latest, seen_at) else {
                continue;
            };
            let row = SentaEndpointIpHistory {
                customer_id,
                endpoint_id,
                ip,
                first_seen,
                last_seen,
            };
            batch.put_cf(self.rows.map.cf, row.key(), row.value()?);
        }
        self.rows
            .map
            .db
            .write(batch)
            .with_context(|| format!("recording IP history for endpoint {endpoint_id}"))
    }

    /// Returns each endpoint of `customer_id` that used `ip` at `at`, in
    /// ascending id order, including a five-minute margin on both sides.
    ///
    /// Reads only rows of this customer and IP. Times are nanoseconds since
    /// the Unix epoch; margin arithmetic saturates at the `i64` bounds.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or decoding the matching history fails.
    pub fn endpoints_by_ip(&self, customer_id: u32, ip: IpAddr, at: i64) -> Result<Vec<Uuid>> {
        let prefix = SentaEndpointIpHistory::address_prefix(customer_id, ip);
        let mut endpoints = BTreeSet::new();
        for row in self.rows.iter(&prefix) {
            let row = row?;
            if row.overlaps(at, at) {
                endpoints.insert(row.endpoint_id);
            }
        }
        Ok(endpoints.into_iter().collect())
    }

    /// Returns each period of `customer_id` in which an endpoint used `ip` at
    /// `at`, with a margin of `margin` nanoseconds on both sides, in the order
    /// of endpoint id and then first seen.
    ///
    /// An endpoint is returned with its period, and once per period if the
    /// margin reaches several of its periods, which are more than fifteen
    /// minutes apart. A `margin` of 0 matches the periods that hold `at`
    /// themselves; it is not to be negative. Reads only rows of this customer
    /// and IP. Times are nanoseconds since the Unix epoch; margin arithmetic
    /// saturates at the `i64` bounds.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or decoding the matching history fails.
    pub fn periods_by_ip(
        &self,
        customer_id: u32,
        ip: IpAddr,
        at: i64,
        margin: i64,
    ) -> Result<Vec<SentaEndpointIpHistory>> {
        let prefix = SentaEndpointIpHistory::address_prefix(customer_id, ip);
        let mut periods = Vec::new();
        for row in self.rows.iter(&prefix) {
            let row = row?;
            if row.overlaps_with_margin(at, at, margin) {
                periods.push(row);
            }
        }
        Ok(periods)
    }

    /// Deletes periods whose last seen is strictly earlier than `cutoff`,
    /// in nanoseconds since the Unix epoch, and returns the number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, decoding or deleting history fails.
    pub fn purge(&self, cutoff: i64) -> Result<usize> {
        self.delete_matching(|row| row.last_seen < cutoff)
    }

    /// Deletes every period of `endpoint_id` across customers and returns
    /// the number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, decoding or deleting history fails.
    pub fn delete_endpoint(&self, endpoint_id: Uuid) -> Result<usize> {
        self.delete_matching(|row| row.endpoint_id == endpoint_id)
    }

    /// Deletes every period of `customer_id` and returns the number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or deleting history fails.
    pub fn delete_customer(&self, customer_id: u32) -> Result<usize> {
        self.rows.delete_prefix(&customer_id.to_be_bytes())
    }

    /// Returns every period in customer, IP, endpoint and first-seen order.
    pub fn iter(&self) -> impl Iterator<Item = Result<SentaEndpointIpHistory>> + 'd + use<'d> {
        self.rows.iter(&[])
    }

    fn delete_matching(&self, matches: impl Fn(&SentaEndpointIpHistory) -> bool) -> Result<usize> {
        let mut batch = WriteBatchWithTransaction::<true>::default();
        let mut deleted = 0;
        for row in self.rows.iter(&[]) {
            let row = row?;
            if matches(&row) {
                batch.delete_cf(self.rows.map.cf, row.key());
                deleted += 1;
            }
        }
        self.rows
            .map
            .db
            .write(batch)
            .context("deleting senta endpoint IP history")?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::tables::senta_endpoint::tests::{TestStore, endpoint};

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    fn period(
        customer_id: u32,
        id: u8,
        ip: IpAddr,
        first: i64,
        last: i64,
    ) -> SentaEndpointIpHistory {
        SentaEndpointIpHistory {
            customer_id,
            endpoint_id: endpoint(id),
            ip,
            first_seen: first,
            last_seen: last,
        }
    }

    fn all(table: &SentaEndpointIpHistoryTable<'_>) -> Vec<SentaEndpointIpHistory> {
        table.iter().collect::<Result<_>>().unwrap()
    }

    #[test]
    fn round_trips_both_ip_families_and_extreme_times() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        for ip in [V4, V6] {
            for time in [i64::MIN, i64::MAX] {
                let row = period(u32::MAX, 1, ip, time, time);
                table.rows.put(&row).unwrap();
                assert_eq!(table.rows.get(&row.key()).unwrap(), Some(row));
            }
        }
        assert_eq!(all(&table).len(), 4);
    }

    #[test]
    fn records_extends_and_splits_at_the_fifteen_minute_boundary() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        table.record(1, endpoint(1), &[V4], 0).unwrap();
        assert_eq!(all(&table), [period(1, 1, V4, 0, 0)]);
        table.record(1, endpoint(1), &[V4], MERGE_GAP - 1).unwrap();
        table.record(1, endpoint(1), &[V4], MERGE_GAP - 2).unwrap();
        assert_eq!(all(&table), [period(1, 1, V4, 0, MERGE_GAP - 1)]);
        let last = 2 * MERGE_GAP - 1;
        table.record(1, endpoint(1), &[V4], last).unwrap();
        assert_eq!(all(&table), [period(1, 1, V4, 0, last)]);
        let next = last + MERGE_GAP + 1;
        table.record(1, endpoint(1), &[V4], next).unwrap();
        assert_eq!(
            all(&table),
            [period(1, 1, V4, 0, last), period(1, 1, V4, next, next)]
        );
        table.record(1, endpoint(1), &[V4], next - 1).unwrap();
        assert_eq!(
            all(&table),
            [period(1, 1, V4, 0, last), period(1, 1, V4, next, next)]
        );
    }

    #[test]
    fn records_distinct_addresses_independently_and_isolates_customers_and_endpoints() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        table.record(1, endpoint(1), &[V4, V6, V4], 0).unwrap();
        table.record(1, endpoint(1), &[V4, V4], 1).unwrap();
        let sequence = table.rows.map.db.latest_sequence_number();
        table.record(1, endpoint(1), &[], 2).unwrap();
        assert_eq!(table.rows.map.db.latest_sequence_number(), sequence);
        table.record(1, endpoint(2), &[V4], MERGE_GAP + 1).unwrap();
        table.record(2, endpoint(1), &[V4], MERGE_GAP + 2).unwrap();
        assert_eq!(
            all(&table),
            [
                period(1, 1, V4, 0, 1),
                period(1, 2, V4, MERGE_GAP + 1, MERGE_GAP + 1),
                period(1, 1, V6, 0, 0),
                period(2, 1, V4, MERGE_GAP + 2, MERGE_GAP + 2),
            ]
        );
    }

    #[test]
    fn selects_the_greatest_last_seen_instead_of_the_last_key() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        table.rows.put(&period(1, 1, V4, 0, 100)).unwrap();
        table.rows.put(&period(1, 1, V4, 1, 2)).unwrap();
        table.record(1, endpoint(1), &[V4], 101).unwrap();
        assert_eq!(
            all(&table),
            [period(1, 1, V4, 0, 101), period(1, 1, V4, 1, 2)]
        );
    }

    #[test]
    fn lookup_includes_both_margins_and_excludes_one_nanosecond_outside() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        table.record(1, endpoint(1), &[V4, V6], 0).unwrap();
        table.record(1, endpoint(1), &[V4, V6], 10).unwrap();
        for ip in [V4, V6] {
            for at in [-LOOKUP_MARGIN, 0, 10 + LOOKUP_MARGIN] {
                assert_eq!(table.endpoints_by_ip(1, ip, at).unwrap(), [endpoint(1)]);
            }
            for at in [-LOOKUP_MARGIN - 1, 11 + LOOKUP_MARGIN] {
                assert_eq!(
                    table.endpoints_by_ip(1, ip, at).unwrap(),
                    Vec::<Uuid>::new()
                );
            }
        }
    }

    #[test]
    fn periods_by_ip_takes_the_margin_and_returns_each_period() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        let rows = [
            period(1, 1, V4, 0, 100),
            period(1, 1, V4, 100 + 2 * MERGE_GAP, 100 + 2 * MERGE_GAP),
            period(1, 2, V4, 50, 60),
        ];
        for row in &rows {
            table.rows.put(row).unwrap();
        }
        for row in [period(1, 3, V6, 0, 100), period(2, 3, V4, 0, 100)] {
            table.rows.put(&row).unwrap();
        }
        let found = |at, margin| table.periods_by_ip(1, V4, at, margin).unwrap();
        // Both ends of a period are in it, and of the margin around it.
        for (margin, inside, outside) in [
            (0, [0, 100], [-1, 101]),
            (7, [-7, 107], [-8, 108]),
            (
                LOOKUP_MARGIN,
                [-LOOKUP_MARGIN, 100 + LOOKUP_MARGIN],
                [-LOOKUP_MARGIN - 1, 101 + LOOKUP_MARGIN],
            ),
        ] {
            for at in inside {
                assert!(found(at, margin).contains(&rows[0]), "{at} {margin}");
            }
            for at in outside {
                assert_eq!(found(at, margin), [], "{at} {margin}");
            }
        }
        assert_eq!(found(55, 0), [rows[0].clone(), rows[2].clone()]);
        assert_eq!(found(49, 0), [rows[0].clone()]);
        // A margin that reaches several periods returns them all, in order.
        assert_eq!(found(100 + MERGE_GAP, MERGE_GAP + 40), rows);
        assert_eq!(found(i64::MAX, i64::MAX), rows);
    }

    #[test]
    fn lookup_deduplicates_sorts_and_reads_only_the_customer_and_ip_prefix() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        for row in [
            period(1, 2, V4, 0, 10),
            period(1, 1, V4, 1, 11),
            period(1, 1, V4, 2, 12),
        ] {
            table.rows.put(&row).unwrap();
        }
        assert_eq!(
            table.endpoints_by_ip(1, V4, 5).unwrap(),
            [endpoint(1), endpoint(2)]
        );
        // Undecodable rows prove a lookup never reads unrelated customers or IPs.
        for row in [
            period(2, 3, V4, 0, 10),
            period(1, 3, V6, 0, 10),
            period(1, 3, Ipv4Addr::new(192, 0, 2, 2).into(), 0, 10),
        ] {
            table
                .rows
                .map
                .db
                .put_cf(table.rows.map.cf, row.key(), b"invalid")
                .unwrap();
        }
        assert_eq!(
            table.endpoints_by_ip(1, V4, 5).unwrap(),
            [endpoint(1), endpoint(2)]
        );
        assert_eq!(table.endpoints_by_ip(0, V4, 5).unwrap(), Vec::<Uuid>::new());
    }

    #[test]
    fn recording_and_lookup_saturate_at_both_time_extremes() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        for ip in [V4, V6] {
            table.record(1, endpoint(1), &[ip], i64::MIN).unwrap();
            table
                .record(1, endpoint(1), &[ip], i64::MIN + MERGE_GAP)
                .unwrap();
            assert_eq!(
                table.endpoints_by_ip(1, ip, i64::MIN).unwrap(),
                [endpoint(1)]
            );
            table.record(1, endpoint(1), &[ip], i64::MAX - 1).unwrap();
            table.record(1, endpoint(1), &[ip], i64::MAX).unwrap();
            table.record(1, endpoint(1), &[ip], i64::MAX).unwrap();
            table.record(1, endpoint(1), &[ip], i64::MAX - 2).unwrap();
            assert_eq!(
                table.endpoints_by_ip(1, ip, i64::MAX).unwrap(),
                [endpoint(1)]
            );
            let prefix = KeyWriter::default().u32(1).ip(ip).finish();
            let rows = table
                .rows
                .iter(&prefix)
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                [
                    period(1, 1, ip, i64::MIN, i64::MIN + MERGE_GAP),
                    period(1, 1, ip, i64::MAX - 1, i64::MAX)
                ]
            );
        }
    }

    #[test]
    fn purge_keeps_the_cutoff_and_deletions_preserve_unrelated_rows() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        for row in [
            period(1, 1, V4, i64::MIN, i64::MIN),
            period(2, 2, V6, -2, -1),
            period(1, 1, V4, 0, 0),
            period(1, 1, V6, 0, 0),
            period(2, 1, V4, 0, 0),
            period(1, 2, V4, 0, 0),
            period(1, 3, V6, 0, 0),
            period(2, 2, V4, i64::MAX, i64::MAX),
        ] {
            table.rows.put(&row).unwrap();
        }
        assert_eq!(table.purge(i64::MIN).unwrap(), 0);
        assert_eq!(table.purge(0).unwrap(), 2);
        assert_eq!(all(&table).len(), 6);
        assert_eq!(table.delete_endpoint(endpoint(1)).unwrap(), 3);
        assert_eq!(
            all(&table),
            [
                period(1, 2, V4, 0, 0),
                period(1, 3, V6, 0, 0),
                period(2, 2, V4, i64::MAX, i64::MAX)
            ]
        );
        assert_eq!(table.delete_endpoint(endpoint(1)).unwrap(), 0);
        assert_eq!(table.delete_customer(1).unwrap(), 2);
        assert_eq!(all(&table), [period(2, 2, V4, i64::MAX, i64::MAX)]);
        assert_eq!(table.purge(i64::MAX).unwrap(), 0);
        assert_eq!(table.delete_customer(1).unwrap(), 0);
        assert_eq!(table.delete_customer(2).unwrap(), 1);
        assert_eq!(all(&table), Vec::<SentaEndpointIpHistory>::new());
    }

    #[test]
    fn recording_does_not_commit_partial_changes_when_reading_an_address_fails() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        table.record(1, endpoint(1), &[V4], 0).unwrap();
        let corrupt = period(1, 1, V6, 0, 0).key();
        table
            .rows
            .map
            .db
            .put_cf(table.rows.map.cf, &corrupt, b"invalid")
            .unwrap();
        assert!(table.record(1, endpoint(1), &[V4, V6], 1).is_err());
        assert_eq!(
            table.rows.get(&period(1, 1, V4, 0, 0).key()).unwrap(),
            Some(period(1, 1, V4, 0, 0))
        );
        table.record(1, endpoint(1), &[], 1).unwrap();
    }

    #[test]
    fn lookup_and_deletion_handle_corrupt_rows_without_partial_deletion() {
        let store = TestStore::new();
        let table = store.store.senta_endpoint_ip_history_map();
        let valid = period(1, 1, V4, 0, 0);
        let unrelated = period(2, 2, V4, 0, 0);
        table.rows.put(&valid).unwrap();
        table.rows.put(&unrelated).unwrap();
        table
            .rows
            .map
            .db
            .put_cf(table.rows.map.cf, period(1, 1, V6, 0, 0).key(), b"invalid")
            .unwrap();

        let error = table.endpoints_by_ip(1, V6, 0).unwrap_err();
        assert!(error.to_string().contains(SentaEndpointIpHistory::TABLE));
        assert!(table.purge(1).is_err());
        assert_eq!(table.rows.get(&valid.key()).unwrap(), Some(valid.clone()));
        assert!(table.delete_endpoint(endpoint(1)).is_err());
        assert_eq!(table.rows.get(&valid.key()).unwrap(), Some(valid));

        // Customer deletion uses keys, so it can also remove undecodable values.
        assert_eq!(table.delete_customer(1).unwrap(), 2);
        assert_eq!(all(&table), [unrelated]);
    }
}
