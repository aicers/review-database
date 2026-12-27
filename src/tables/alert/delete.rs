//! The deletion of alerts with their events, by age and for a customer.
//!
//! A step deletes at most [`ROWS_PER_STEP`] alerts and events together, so that a
//! caller that shares the store under a lock can release it between two steps.
//! Each step finds what is left from the start of an index, so nothing has to be
//! kept between two of them.

use anyhow::Result;

use super::{
    AlertTable, CLOSED, DELETED, OPENED_OF_CUSTOMER, closed_keys, customer_prefix, decode_alert,
    deleted_key, event_key, events_prefix, keys, last_number, open_key, opened_keys, prefix,
    time_bytes,
};
use crate::tables::txn::{delete, get_for_update, put, write};

/// The most alerts and events one step deletes.
const ROWS_PER_STEP: usize = 10_000;
/// The most events deleted in one transaction.
const EVENTS_PER_TRANSACTION: usize = 500;

/// Which alerts are deleted.
#[derive(Clone, Copy, Debug)]
pub(super) enum Rule {
    ClosedBefore(i64),
    OfCustomer(u32),
}

impl AlertTable<'_> {
    /// Makes one step of the deletion of all alerts that closed before
    /// `closed_before`, with their events, and returns whether none is left.
    ///
    /// The time is in nanoseconds since the Unix epoch, UTC. An alert that closed at
    /// that time or later stays, and an open one is never deleted, however old it
    /// is. The caller does this periodically, such as with the time a year ago, and
    /// calls it until it returns `true`.
    ///
    /// # Steps
    ///
    /// A step deletes at most 10,000 alerts and events together, so that a caller
    /// that shares the store under a lock holds it for a short time only. Other
    /// callers get their turn only if the caller releases the store between two
    /// steps.
    ///
    /// Nothing has to be kept between two steps. If the process ends in between,
    /// calling this again, with the same time or a later one, finishes the work. An
    /// alert disappears at once with all its events, also if a step ends before the
    /// events are deleted from the disk.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored row cannot be decoded or the database operation
    /// fails. What the step committed before stays.
    pub fn retention_step(&self, closed_before: i64) -> Result<bool> {
        self.deletion_step(Rule::ClosedBefore(closed_before), ROWS_PER_STEP)
    }

    /// Makes one step of the deletion of all alerts of the customer `customer_id`,
    /// open ones included, with their events, and returns whether none is left.
    ///
    /// The caller calls this until it returns `true`. It first stops opening alerts
    /// for the customer. The steps, and what becomes of an interrupted run, are as
    /// in [`retention_step`](Self::retention_step).
    ///
    /// # Errors
    ///
    /// Returns an error if a stored row cannot be decoded or the database operation
    /// fails. What the step committed before stays.
    pub fn customer_deletion_step(&self, customer_id: u32) -> Result<bool> {
        self.deletion_step(Rule::OfCustomer(customer_id), ROWS_PER_STEP)
    }

    /// Makes a step that deletes at most `rows` alerts and events.
    pub(super) fn deletion_step(&self, rule: Rule, rows: usize) -> Result<bool> {
        let mut left = rows;
        // The rest of an alert that an earlier step, of any rule, began with.
        for number in self.first_numbers(&[DELETED], None, left)? {
            if !self.delete_events(number, &mut left)? {
                return Ok(false);
            }
        }
        let (prefix, before) = match rule {
            Rule::ClosedBefore(time) => (vec![CLOSED], Some(time)),
            Rule::OfCustomer(id) => (customer_prefix(OPENED_OF_CUSTOMER, Some(id)), None),
        };
        let wanted = left;
        let numbers = self.first_numbers(&prefix, before, wanted)?;
        let is_rest = numbers.len() < wanted;
        for number in numbers {
            if left == 0 {
                return Ok(false);
            }
            self.delete_alert(number)?;
            left -= 1;
            if !self.delete_events(number, &mut left)? {
                return Ok(false);
            }
        }
        Ok(is_rest)
    }

    /// Returns the numbers at the ends of the first `limit` keys that start with
    /// `start`, and that are, for an index by time, of a time before `before`.
    fn first_numbers(&self, start: &[u8], before: Option<i64>, limit: usize) -> Result<Vec<u64>> {
        let snapshot = self.db.snapshot();
        let mut opts = prefix(start);
        if let Some(before) = before {
            opts.set_iterate_upper_bound([start, &time_bytes(before)].concat());
        }
        keys(&snapshot, &self.indexes, opts)
            .take(limit)
            .map(|key| last_number(&key?))
            .collect()
    }

    /// Deletes the alert `number` and marks its events as deleted.
    fn delete_alert(&self, number: u64) -> Result<()> {
        write(self.db, |txn| {
            let key = number.to_be_bytes();
            let Some(row) = get_for_update(txn, &self.alerts, &key)? else {
                // Another run was faster.
                return Ok(());
            };
            let alert = decode_alert(number, &row)?;
            match alert.closed {
                Some(closing) => {
                    for key in closed_keys(&alert, closing) {
                        delete(txn, &self.indexes, &key)?;
                    }
                }
                None => delete(txn, &self.indexes, &open_key(&alert.condition))?,
            }
            for key in opened_keys(&alert) {
                delete(txn, &self.indexes, &key)?;
            }
            put(txn, &self.indexes, &deleted_key(number), &[])?;
            delete(txn, &self.alerts, &key)
        })
    }

    /// Deletes at most `left` events of the deleted alert `number`, takes them off
    /// `left`, and returns whether none is left, which also clears the mark.
    fn delete_events(&self, number: u64, left: &mut usize) -> Result<bool> {
        let events = self.first_numbers(&events_prefix(number), None, *left)?;
        for chunk in events.chunks(EVENTS_PER_TRANSACTION) {
            write(self.db, |txn| {
                for event in chunk {
                    delete(txn, &self.events, &event.to_be_bytes())?;
                    delete(txn, &self.indexes, &event_key(number, *event))?;
                }
                Ok(())
            })?;
        }
        if events.len() == *left {
            // There may be more.
            *left = 0;
            return Ok(false);
        }
        *left -= events.len();
        write(self.db, |txn| {
            delete(txn, &self.indexes, &deleted_key(number))
        })?;
        Ok(true)
    }
}
