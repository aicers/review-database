//! The insert-once shell close statements received from endpoints.

use anyhow::{Context, Result};
use rocksdb::IteratorMode;
use uuid::Uuid;

use super::{KeyReader, KeyWriter, trust::Row};
use crate::{EXCLUSIVE, Table, types::FromKeyValue};

const RETENTION: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;

/// A shell close statement, keyed by customer, endpoint and opening command.
///
/// Statements are inserted once through
/// [`Store::insert_senta_endpoint_shell_close_statement`](crate::Store::insert_senta_endpoint_shell_close_statement).
/// A duplicate leaves every stored field unchanged. An insert result is returned
/// only after its synchronous transaction commits; an error writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentaEndpointShellCloseStatement {
    /// The endpoint's customer.
    pub customer_id: u32,
    /// The endpoint that closed the shell.
    pub endpoint_id: Uuid,
    /// The command that opened the shell.
    pub command_id: Uuid,
    /// The shell session.
    pub session_id: Uuid,
    /// The close reason, uninterpreted.
    pub reason: String,
    /// The JWS exactly as received.
    pub statement: String,
    /// The receipt time, in nanoseconds since the Unix epoch.
    pub received_at: i64,
    /// The command's expiry, in nanoseconds since the Unix epoch.
    ///
    /// Insertion copies this from the command row, ignoring the supplied value.
    pub expires_at: i64,
}

/// The committed result of inserting a shell close statement once.
///
/// Both variants contain the stored row and are returned only after the
/// transaction commits. A refused or failed insert returns an error instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SentaEndpointShellCloseStatementOutcome {
    /// The first statement stored under this key.
    Inserted(SentaEndpointShellCloseStatement),
    /// The previously stored statement, left unchanged.
    Already(SentaEndpointShellCloseStatement),
}

fn endpoint_prefix(customer_id: u32, endpoint_id: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer_id)
        .uuid(endpoint_id)
        .finish()
}

pub(crate) fn key(customer_id: u32, endpoint_id: Uuid, command_id: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer_id)
        .uuid(endpoint_id)
        .uuid(command_id)
        .finish()
}

impl Row for SentaEndpointShellCloseStatement {
    const FAMILY: &'static str = crate::tables::SENTA_ENDPOINT_SHELL_CLOSE_STATEMENTS;
    const NAME: &'static str = "senta endpoint shell close statement";

    fn key(&self) -> Vec<u8> {
        key(self.customer_id, self.endpoint_id, self.command_id)
    }

    fn value(&self) -> Result<Vec<u8>> {
        crate::tables::serialize(&(
            self.session_id,
            &self.reason,
            &self.statement,
            self.received_at,
            self.expires_at,
        ))
    }
}

impl FromKeyValue for SentaEndpointShellCloseStatement {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let mut reader = KeyReader::new(key);
        let customer_id = reader.u32()?;
        let endpoint_id = reader.uuid()?;
        let command_id = reader.uuid()?;
        reader.finish()?;
        let (session_id, reason, statement, received_at, expires_at) =
            crate::tables::deserialize(value)
                .context("decoding senta endpoint shell close statement")?;
        Ok(Self {
            customer_id,
            endpoint_id,
            command_id,
            session_id,
            reason,
            statement,
            received_at,
            expires_at,
        })
    }
}

impl Table<'_, SentaEndpointShellCloseStatement> {
    /// Returns the statement stored under the customer, endpoint and command key.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or decoding the statement fails.
    pub fn get(
        &self,
        customer_id: u32,
        endpoint_id: Uuid,
        command_id: Uuid,
    ) -> Result<Option<SentaEndpointShellCloseStatement>> {
        self.row(&key(customer_id, endpoint_id, command_id))
    }

    /// Returns every statement of this customer's endpoint, in command order.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or decoding a matching statement fails.
    pub fn of_endpoint(
        &self,
        customer_id: u32,
        endpoint_id: Uuid,
    ) -> Result<Vec<SentaEndpointShellCloseStatement>> {
        self.rows_with_prefix(&endpoint_prefix(customer_id, endpoint_id))
    }

    /// Deletes one statement and returns the number removed, zero if absent.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, deleting or committing fails.
    pub fn delete(&self, customer_id: u32, endpoint_id: Uuid, command_id: Uuid) -> Result<usize> {
        self.delete_statements(&key(customer_id, endpoint_id, command_id), None)
    }

    /// Deletes every statement of this customer's endpoint and returns the count.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, deleting or committing fails.
    pub fn delete_endpoint(&self, customer_id: u32, endpoint_id: Uuid) -> Result<usize> {
        self.delete_statements(&endpoint_prefix(customer_id, endpoint_id), None)
    }

    /// Deletes statements past retention at `now` and returns the count removed.
    ///
    /// Times are nanoseconds since the Unix epoch. A statement is removed only
    /// when `now > expires_at.saturating_add(7 days)`; equality is retained.
    ///
    /// # Errors
    ///
    /// Returns an error if reading, decoding, deleting or committing fails.
    pub fn purge(&self, now: i64) -> Result<usize> {
        self.delete_statements(&[], Some(now))
    }

    fn delete_statements(&self, prefix: &[u8], now: Option<i64>) -> Result<usize> {
        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let mut opts = rocksdb::ReadOptions::default();
            opts.set_iterate_range(rocksdb::PrefixRange(prefix));
            let mut deleted = 0;
            for entry in self
                .map
                .db
                .iterator_cf_opt(self.map.cf, opts, IteratorMode::Start)
            {
                let (key, _) = entry.context("scanning senta endpoint shell close statements")?;
                let Some(value) = txn
                    .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                    .context("reading senta endpoint shell close statement for deletion")?
                else {
                    continue;
                };
                if let Some(now) = now {
                    let row = SentaEndpointShellCloseStatement::from_key_value(&key, &value)?;
                    if now <= row.expires_at.saturating_add(RETENTION) {
                        continue;
                    }
                }
                txn.delete_cf(self.map.cf, &key)
                    .context("deleting senta endpoint shell close statement")?;
                deleted += 1;
            }
            txn.commit()
                .context("committing senta endpoint shell close statement deletion")?;
            Ok(deleted)
        })
    }
}
