//! The signature rule sources a Central Manager keeps for the
//! Semi-supervised Engine's signature models, and what the engines report
//! about them.
//!
//! Per [`SignatureSource`] the store keeps the versions it received, each
//! with its original archive and, once converted, the converter's rule set
//! and result summary, and which of them is applied, kept for rollback or
//! staged for review. It also keeps the rules an operator turned off, the
//! revision of the rule sets pushed to engines, each engine instance's last
//! [`SignatureStatusReport`] and, for each customer, the daily sums of the
//! detection events the engines cut.
//!
//! The archive, the rule set and the summary are opaque here: they are
//! stored and returned unchanged. Sigma conversions may also carry an opaque
//! endpoint target result, deleted with their rule sets. The endpoint view
//! reads applied Sigma results, revisions and overrides from one snapshot.
//!
//! A conversion can end the caller's process, which then finds the version as
//! it left it. So the store also counts the conversion attempts begun for a
//! version with a converter version, and keeps whether the caller gave the
//! version up for it. Both are void for any other converter version.
//!
//! Source versions, order keys, digests and every time are the caller's; no
//! operation reads the clock.
//!
//! Every operation on a version or a source runs in one transaction that
//! reads the source's row for update and, when it changes anything, writes
//! it, so concurrent operations on one source conflict and are retried one
//! after another. Beginning and withdrawing a conversion attempt read the
//! version's row and its attempts for update instead. Every read of a
//! transaction sees the snapshot taken when it began, so an operation
//! refuses only on a state that existed. An operation that returns an error
//! changes nothing.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow};
use jiff::{Timestamp, civil::Date, tz::TimeZone};
use review_protocol::types::{
    DetectionModel, IndicatorKind, SignatureRuleSet, SignatureRules, SignatureSource,
    SignatureStatusReport, TruncationKey,
};
use rocksdb::{
    ColumnFamily, DBAccess, DBIteratorWithThreadMode, Direction, IteratorMode,
    OptimisticTransactionDB, OptimisticTransactionOptions, ReadOptions, Transaction, WriteOptions,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Agent, AgentKind, EXCLUSIVE, EngineDocumentError, ModelInstance, Store, tables,
    types::FromKeyValue,
};

/// The most kept versions a source has.
const MAX_KEPT: usize = 2;

/// The most conversion attempts begun for a version with one converter
/// version.
const MAX_ATTEMPTS: u32 = 2;

/// The key of the single row of the `signature push revision` family.
const PUSH_REVISION_KEY: &[u8] = b"revision";

/// The states a conversion or a reconversion takes.
const ATTEMPTABLE: &[SignatureVersionState] = &[
    SignatureVersionState::Converting,
    SignatureVersionState::Applied,
    SignatureVersionState::Kept,
    SignatureVersionState::Staged,
];

/// The states a reconversion takes.
const RECONVERTIBLE: &[SignatureVersionState] = &[
    SignatureVersionState::Applied,
    SignatureVersionState::Kept,
    SignatureVersionState::Staged,
];

/// An optimistic transaction whose reads all see the snapshot taken when it
/// began.
///
/// Without a snapshot each read sees whatever was committed by then, so
/// reads made after a concurrent commit mix two states, and an operation
/// may refuse on a state that never existed — a row it read naming a
/// version the concurrent commit has since deleted. Only a commit checks
/// for conflicts, and an operation that refuses never commits. Reading the
/// snapshot makes a refusal reflect the state at the transaction's start,
/// and the commit, which checks every key read or written against the
/// same snapshot, fails when anything read has changed since.
pub(crate) struct Txn<'d>(Transaction<'d, OptimisticTransactionDB>);

impl<'d> Txn<'d> {
    pub(crate) fn begin(db: &'d OptimisticTransactionDB) -> Self {
        let mut options = OptimisticTransactionOptions::new();
        options.set_snapshot(true);
        Self(db.transaction_opt(&WriteOptions::default(), &options))
    }

    /// Returns read options reading the transaction's snapshot.
    ///
    /// The snapshot belongs to the transaction, which `set_snapshot` made
    /// take it at its start; the handle `snapshot()` returns only wraps it,
    /// and the read options keep the snapshot itself, so dropping the
    /// handle here leaves them valid for as long as the transaction lives.
    pub(crate) fn snapshot_read(&self) -> ReadOptions {
        let mut read = ReadOptions::default();
        read.set_snapshot(&self.0.snapshot());
        read
    }

    /// Returns the transaction itself, whose own reads do not see the
    /// snapshot. A key read for update through it still conflicts with a
    /// change since the snapshot.
    pub(crate) fn raw(&self) -> &Transaction<'d, OptimisticTransactionDB> {
        &self.0
    }

    pub(crate) fn get_for_update_cf(
        &self,
        cf: &ColumnFamily,
        key: impl AsRef<[u8]>,
        exclusive: bool,
    ) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.0
            .get_for_update_cf_opt(cf, key, exclusive, &self.snapshot_read())
    }

    pub(crate) fn iterator_cf(
        &self,
        cf: &ColumnFamily,
        mode: IteratorMode,
    ) -> DBIteratorWithThreadMode<'_, Transaction<'d, OptimisticTransactionDB>> {
        self.0.iterator_cf_opt(cf, self.snapshot_read(), mode)
    }

    pub(crate) fn put_cf(
        &self,
        cf: &ColumnFamily,
        key: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
    ) -> Result<(), rocksdb::Error> {
        self.0.put_cf(cf, key, value)
    }

    pub(crate) fn delete_cf(
        &self,
        cf: &ColumnFamily,
        key: impl AsRef<[u8]>,
    ) -> Result<(), rocksdb::Error> {
        self.0.delete_cf(cf, key)
    }

    pub(crate) fn commit(self) -> Result<(), rocksdb::Error> {
        self.0.commit()
    }
}

/// The endpoint rules and dropped rules produced by a converter, opaque to storage.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointTargetResult {
    pub rules: Vec<EndpointRule>,
    pub dropped: Vec<DroppedEndpointRule>,
    pub summary: String,
}

/// A serialized endpoint rule and its converter metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointRule {
    pub rule_id: String,
    pub kind: String,
    pub senta_kind: u16,
    pub title: String,
    pub severity: String,
    pub rule: Vec<u8>,
}

/// A rule the endpoint converter dropped, with its verbatim reason.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DroppedEndpointRule {
    pub rule_id: String,
    pub kind: String,
    pub reason: String,
    pub title: String,
    pub severity: Option<String>,
}

/// The applied endpoint conversion of one enabled Sigma source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointViewSource {
    pub source: SignatureSource,
    pub version_id: u64,
    pub source_version: String,
    pub converter_version: String,
    pub applied_at: Timestamp,
    pub endpoint_target: Option<EndpointTargetResult>,
}

/// A consistent snapshot of the inputs to customer endpoint packs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointView {
    pub signature_push_revision: u64,
    pub endpoint_target_revision: u64,
    pub disabled_rules: Vec<(SignatureSource, String)>,
    pub sources: Vec<EndpointViewSource>,
}

fn is_sigma(source: SignatureSource) -> bool {
    matches!(
        source,
        SignatureSource::SigmaHq | SignatureSource::SigmaHqEmerging
    )
}

/// Where a signature rule source's version sorts among the versions of its
/// source: a UTC date and, for sources that number their releases, a
/// number.
///
/// The order is partial: see [`is_earlier_than`](Self::is_earlier_than).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignatureOrderKey {
    /// The UTC date of the version.
    pub date: Date,
    /// The version's number within its date, if the source numbers them.
    pub number: Option<u64>,
}

impl SignatureOrderKey {
    /// Returns whether this key is earlier than `other`: its date is
    /// earlier, or the dates are equal, both keys have a number and this
    /// key's is smaller.
    ///
    /// Keys with equal dates of which only one has a number are not earlier
    /// than each other.
    #[must_use]
    pub fn is_earlier_than(&self, other: &Self) -> bool {
        match (self.number, other.number) {
            (Some(a), Some(b)) if self.date == other.date => a < b,
            _ => self.date < other.date,
        }
    }
}

/// How a signature source version was received.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SignatureOrigin {
    /// Fetched from the source's publisher.
    Fetch,
    /// Uploaded by an operator.
    Upload,
}

/// The state of a signature source version.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SignatureVersionState {
    /// Received, its conversion not finished.
    Converting,
    /// Converted and waiting for review; at most one per source.
    Staged,
    /// The version engines match against; at most one per source.
    Applied,
    /// Applied earlier and kept for rollback; at most two per source.
    Kept,
    /// Its conversion failed; only the most recent one per source is kept,
    /// without its archive.
    Failed,
    /// Discarded while converting or staged, or replaced while staged; only
    /// the most recent one per source is kept, without its archive and rule
    /// set.
    Discarded,
}

/// The record of a signature source version, without its archive and rule
/// set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignatureVersion {
    /// The id this crate assigned: unique across sources and never reused.
    pub id: u64,
    pub source: SignatureSource,
    /// The version of the source's rule set, as the caller named it.
    pub source_version: String,
    pub order_key: SignatureOrderKey,
    /// The label a fetcher passed with the archive.
    pub fetch_label: Option<String>,
    /// The version of the converter that produced the rule set; `None`
    /// until a conversion succeeds.
    pub converter_version: Option<String>,
    pub origin: SignatureOrigin,
    /// The URL the archive was fetched from.
    pub fetched_url: Option<String>,
    /// The SHA-256 digest of the archive.
    pub archive_sha256: [u8; 32],
    /// The digest of the archive's content, compared byte for byte.
    pub content_digest: Vec<u8>,
    /// When the archive was received.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub received_at: Timestamp,
    pub state: SignatureVersionState,
    /// Why the conversion failed; set in the `Failed` state.
    pub failure_reason: Option<String>,
    /// The converter's result summary, opaque to this crate.
    pub summary: Option<String>,
    /// The caller time of the latest apply, or none before the first apply.
    pub applied_at: Option<Timestamp>,
}

/// A version of a signature source to store with
/// [`Store::ingest_signature_version`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NewSignatureVersion<'a> {
    pub source: SignatureSource,
    pub source_version: &'a str,
    pub order_key: SignatureOrderKey,
    pub fetch_label: Option<&'a str>,
    pub origin: SignatureOrigin,
    pub fetched_url: Option<&'a str>,
    pub archive_sha256: [u8; 32],
    pub content_digest: &'a [u8],
    pub received_at: Timestamp,
    /// The original archive.
    pub archive: &'a [u8],
}

/// The answer to [`Store::begin_signature_conversion_attempt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureConversionAttempt {
    /// The attempt was begun and recorded.
    Begun {
        /// The number of attempts begun with the converter version, this one
        /// included.
        count: u32,
    },
    /// Two attempts were already begun with the converter version, so no
    /// other was, and nothing changed.
    LimitReached,
}

/// The outcome of a reconversion of a signature source version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SignatureReconversionOutcome {
    /// The reconversion succeeded, with the rule counts the caller gave.
    Succeeded {
        /// The number of rules the previous rule set accepted; `None` when
        /// the caller could not determine it.
        previous_rule_count: Option<u64>,
        /// The number of rules the new rule set accepts.
        rule_count: u64,
    },
    /// The reconversion failed for the reason given.
    Failed { reason: String },
}

/// The record of the last reconversion of a source's version.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignatureReconversion {
    /// When the reconversion finished, as the caller gave it.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub time: Timestamp,
    /// The version reconverted.
    pub version_id: u64,
    /// The converter version the version had before the reconversion.
    pub previous_converter_version: Option<String>,
    /// The converter version the reconversion used.
    pub attempted_converter_version: String,
    pub outcome: SignatureReconversionOutcome,
}

/// A successful reconversion, given to
/// [`Store::complete_signature_reconversion`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureReconversionSuccess<'a> {
    /// The converter version that produced `rule_set`.
    pub converter_version: &'a str,
    /// The new serialized rule set.
    pub rule_set: &'a [u8],
    /// The endpoint conversion result; none removes any previous result.
    pub endpoint_target: Option<&'a EndpointTargetResult>,
    /// The converter's new result summary.
    pub summary: &'a str,
    /// The number of rules the previous rule set accepted; `None` when it
    /// could not be determined.
    pub previous_rule_count: Option<u64>,
    /// The number of rules the new rule set accepts.
    pub rule_count: u64,
    /// When the reconversion finished.
    pub time: Timestamp,
}

/// The state of a signature source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureSourceState {
    pub source: SignatureSource,
    /// Whether the source's rules are pushed to engines.
    pub enabled: bool,
    /// The applied version.
    pub applied: Option<u64>,
    /// The versions kept for rollback, newest first, at most two.
    pub kept: Vec<u64>,
    /// The version staged for review.
    pub staged: Option<u64>,
    /// The record of the last reconversion of one of the source's versions.
    pub last_reconversion: Option<SignatureReconversion>,
}

/// A signature rule an operator turned off.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureRuleOverride {
    pub source: SignatureSource,
    /// The rule's id within its source.
    pub rule_id: String,
    /// The account that turned the rule off.
    pub account: String,
    /// When the rule was turned off.
    pub time: Timestamp,
}

/// A policy called with the current and proposed delivered signature snapshots,
/// respectively. See [`Store::set_signature_snapshot_validator`].
pub type SignatureSnapshotValidator =
    dyn Fn(&SignatureRules, &SignatureRules) -> Result<()> + Send + Sync;

/// The error returned inside a signature mutation's `anyhow::Error` when a
/// configured [`SignatureSnapshotValidator`] rejects its proposal.
#[derive(Debug, Error)]
#[error("signature snapshot rejected: {reason:#}")]
pub struct SignatureSnapshotRejection {
    #[source]
    pub reason: anyhow::Error,
}

/// The last signature status report of an engine instance.
///
/// Model count blocks are kept as received, including the distinction between
/// an absent block and one whose counts are all zero.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignatureStatus {
    pub report: SignatureStatusReport,
    /// When the report was received.
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub received_at: Timestamp,
}

/// The number of detection events of one model and one rule or indicator
/// the engines cut on one UTC date, summed over the reports received for the
/// customers read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureTruncationDaily {
    /// The UTC date of the windows the counts are of.
    pub date: Date,
    pub detection_model: DetectionModel,
    /// The rule or normalized indicator whose detection events were cut.
    pub key: TruncationKey,
    /// The sum of the counts, saturating at `u64::MAX`.
    pub count: u64,
}

/// A refusal of a signature source operation.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SignatureError {
    /// An endpoint result was supplied for a non-Sigma source.
    #[error("endpoint target results require a Sigma source")]
    InvalidEndpointSource,
    /// Endpoint rule keys are repeated or out of order.
    #[error("endpoint rules must be strictly ascending by rule id and senta kind")]
    InvalidEndpointOrder,
    /// The content digest is that of the source's applied or staged
    /// version.
    #[error("the content is already present as signature version {version_id}")]
    AlreadyPresent { version_id: u64 },
    /// The order key is earlier than that of the source's applied version.
    #[error("the version is older than applied signature version {applied_version_id}")]
    OlderThanApplied { applied_version_id: u64 },
    /// No version has the id.
    #[error("signature version {version_id} does not exist")]
    UnknownVersion { version_id: u64 },
    /// The version is in a state the operation does not take.
    #[error("signature version {version_id} is {state:?}, which the operation does not take")]
    InvalidState {
        version_id: u64,
        state: SignatureVersionState,
    },
}

/// A state in which a version keeps neither archive nor rule set, and of
/// which a source keeps only the most recent version.
#[derive(Clone, Copy)]
enum Retired {
    Failed,
    Discarded,
}

/// The stored row of a source.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct SourceRow {
    enabled: bool,
    applied: Option<u64>,
    kept: Vec<u64>,
    staged: Option<u64>,
    /// The most recent `Failed` version, the only one kept.
    failed: Option<u64>,
    /// The most recent `Discarded` version, the only one kept.
    discarded: Option<u64>,
    last_reconversion: Option<SignatureReconversion>,
}

impl SourceRow {
    fn into_state(self, source: SignatureSource) -> SignatureSourceState {
        SignatureSourceState {
            source,
            enabled: self.enabled,
            applied: self.applied,
            kept: self.kept,
            staged: self.staged,
            last_reconversion: self.last_reconversion,
        }
    }
}

/// The stored row of the conversion attempts of a version. All of it is about
/// `converter_version`, so it is void for another one.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct AttemptRow {
    converter_version: String,
    /// The number of attempts begun, at most [`MAX_ATTEMPTS`].
    begun: u32,
    /// Why the version was given up, if it was.
    given_up: Option<String>,
}

impl AttemptRow {
    fn new(converter_version: &str) -> Self {
        Self {
            converter_version: converter_version.to_owned(),
            begun: 0,
            given_up: None,
        }
    }
}

/// The stored row of a rule override.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct OverrideRow {
    account: String,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    time: Timestamp,
}

/// The column families of the signature records.
struct Families<'d> {
    db: &'d OptimisticTransactionDB,
    validator: Option<&'d SignatureSnapshotValidator>,
    sources: &'d ColumnFamily,
    versions: &'d ColumnFamily,
    archives: &'d ColumnFamily,
    rule_sets: &'d ColumnFamily,
    endpoint_results: &'d ColumnFamily,
    attempts: &'d ColumnFamily,
    endpoint_revision: &'d ColumnFamily,
    overrides: &'d ColumnFamily,
    revision: &'d ColumnFamily,
    status: &'d ColumnFamily,
    daily: &'d ColumnFamily,
    meta: &'d ColumnFamily,
}

pub(crate) fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    use bincode::Options;
    Ok(bincode::DefaultOptions::new().serialize(value)?)
}

pub(crate) fn deserialize<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T> {
    use bincode::Options;
    Ok(bincode::DefaultOptions::new().deserialize(bytes)?)
}

fn source_key(source: SignatureSource) -> [u8; 4] {
    u32::from(source).to_be_bytes()
}

fn source_of(bytes: &[u8]) -> Result<SignatureSource> {
    let number = u32::from_be_bytes(
        bytes
            .try_into()
            .context("signature source key is not four bytes")?,
    );
    SignatureSource::try_from(number).map_err(|_| anyhow!("unknown signature source {number}"))
}

fn override_key(source: SignatureSource, rule_id: &str) -> Vec<u8> {
    let mut key = source_key(source).to_vec();
    key.extend(rule_id.as_bytes());
    key
}

fn override_of(key: &[u8]) -> Result<(SignatureSource, String)> {
    let (source, rule_id) = key
        .split_at_checked(4)
        .context("signature rule override key is too short")?;
    let rule_id = std::str::from_utf8(rule_id)
        .context("signature rule id is not UTF-8")?
        .to_owned();
    Ok((source_of(source)?, rule_id))
}

fn disabled_rules(
    rows: DBIteratorWithThreadMode<'_, impl DBAccess>,
) -> Result<Vec<(SignatureSource, String)>> {
    rows.map(|entry| {
        let (key, _) = entry.context("cannot read signature rule overrides")?;
        override_of(&key)
    })
    .collect()
}

/// The length of the date a daily key starts with.
const DATE_KEY_LEN: usize = 4;

/// Returns the four bytes a date sorts by in a daily key: the year with its
/// sign bit flipped, the month and the day.
fn date_key(date: Date) -> [u8; DATE_KEY_LEN] {
    let [y0, y1] = (u16::from_be_bytes(date.year().to_be_bytes()) ^ 0x8000).to_be_bytes();
    [
        y0,
        y1,
        date.month().unsigned_abs(),
        date.day().unsigned_abs(),
    ]
}

/// The length of the date and the customer a daily key starts with.
const DAILY_PREFIX_LEN: usize = DATE_KEY_LEN + size_of::<u32>();

/// Returns the bytes the daily keys of the UTC date and the customer start
/// with: the four of the date and the customer id in big-endian, so that the
/// keys sort by date first.
fn daily_prefix(date: Date, customer_id: u32) -> [u8; DAILY_PREFIX_LEN] {
    let [d0, d1, d2, d3] = date_key(date);
    let [c0, c1, c2, c3] = customer_id.to_be_bytes();
    [d0, d1, d2, d3, c0, c1, c2, c3]
}

/// The tag that starts the rule part of a daily key.
const DAILY_RULE_TAG: u8 = 0;
/// The tag that starts the indicator part of a daily key.
const DAILY_INDICATOR_TAG: u8 = 1;

/// Returns the tag that stands for an indicator kind in a daily key.
///
/// The tags are this crate's, not serde's declaration order, so that a
/// later reordering of [`IndicatorKind`] cannot change a stored key.
fn indicator_kind_tag(kind: IndicatorKind) -> u8 {
    match kind {
        IndicatorKind::IpNetwork => 0,
        IndicatorKind::Domain => 1,
        IndicatorKind::Url => 2,
        IndicatorKind::Ja3 => 3,
        IndicatorKind::UserAgent => 4,
        IndicatorKind::Sha256 => 5,
    }
}

fn indicator_kind_of(tag: u8) -> Result<IndicatorKind> {
    Ok(match tag {
        0 => IndicatorKind::IpNetwork,
        1 => IndicatorKind::Domain,
        2 => IndicatorKind::Url,
        3 => IndicatorKind::Ja3,
        4 => IndicatorKind::UserAgent,
        5 => IndicatorKind::Sha256,
        _ => return Err(anyhow!("unknown indicator kind tag {tag}")),
    })
}

/// Appends `text` to `key` behind its length as a big-endian `u32`, so that
/// what follows it can never be read as part of it.
pub(crate) fn push_length_prefixed(key: &mut Vec<u8>, text: &str) -> Result<()> {
    let len = u32::try_from(text.len()).context("key component is longer than u32::MAX")?;
    key.extend(len.to_be_bytes());
    key.extend(text.as_bytes());
    Ok(())
}

/// Splits a component [`push_length_prefixed`] wrote off the front of
/// `bytes`, returning it and the rest.
pub(crate) fn split_length_prefixed(bytes: &[u8]) -> Result<(&str, &[u8])> {
    let (len, rest) = bytes
        .split_at_checked(4)
        .context("length-prefixed key component is too short")?;
    let len = usize::try_from(u32::from_be_bytes(len.try_into()?))?;
    let (text, rest) = rest
        .split_at_checked(len)
        .context("length-prefixed key component is truncated")?;
    Ok((
        std::str::from_utf8(text).context("key component is not UTF-8")?,
        rest,
    ))
}

/// Returns what follows [`daily_prefix`] in the daily key of the model and
/// the truncation key.
///
/// After the model comes a tag telling a rule from an indicator. A rule
/// continues with its source and ends with its rule id; an indicator
/// continues with its length-prefixed list id and its kind's tag, and ends
/// with its normalized value. No two different keys share their bytes, and
/// the bytes of one are never a prefix of another's before its last
/// component.
fn daily_key(model: DetectionModel, key: &TruncationKey) -> Result<Vec<u8>> {
    let mut bytes = u32::from(model).to_be_bytes().to_vec();
    match key {
        TruncationKey::Rule { source, rule_id } => {
            bytes.push(DAILY_RULE_TAG);
            bytes.extend(source_key(*source));
            bytes.extend(rule_id.as_bytes());
        }
        TruncationKey::Indicator {
            list_id,
            indicator_kind,
            indicator,
        } => {
            bytes.push(DAILY_INDICATOR_TAG);
            push_length_prefixed(&mut bytes, list_id)?;
            bytes.push(indicator_kind_tag(*indicator_kind));
            bytes.extend(indicator.as_bytes());
        }
    }
    Ok(bytes)
}

/// Returns the sum `count` of the UTC date and what [`daily_key`] returned.
fn daily_of(date: Date, key: &[u8], count: u64) -> Result<SignatureTruncationDaily> {
    let malformed = || anyhow!("malformed signature truncation daily key");
    let (model, rest) = key.split_at_checked(4).ok_or_else(malformed)?;
    let (&tag, rest) = rest.split_first().ok_or_else(malformed)?;
    let model = u32::from_be_bytes(model.try_into()?);
    let detection_model =
        DetectionModel::try_from(model).map_err(|_| anyhow!("unknown detection model {model}"))?;
    let key = match tag {
        DAILY_RULE_TAG => {
            let (source, rule_id) = rest.split_at_checked(4).ok_or_else(malformed)?;
            TruncationKey::Rule {
                source: source_of(source)?,
                rule_id: std::str::from_utf8(rule_id)
                    .context("signature rule id is not UTF-8")?
                    .to_owned(),
            }
        }
        DAILY_INDICATOR_TAG => {
            let (list_id, rest) = split_length_prefixed(rest)?;
            let (&kind, indicator) = rest.split_first().ok_or_else(malformed)?;
            TruncationKey::Indicator {
                list_id: list_id.to_owned(),
                indicator_kind: indicator_kind_of(kind)?,
                indicator: std::str::from_utf8(indicator)
                    .context("indicator is not UTF-8")?
                    .to_owned(),
            }
        }
        _ => return Err(anyhow!("unknown signature truncation daily key tag {tag}")),
    };
    Ok(SignatureTruncationDaily {
        date,
        detection_model,
        key,
        count,
    })
}

pub(crate) fn u64_of(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(
        bytes
            .try_into()
            .context("stored counter is not eight bytes")?,
    ))
}

impl<'d> Families<'d> {
    fn open(
        db: &'d OptimisticTransactionDB,
        validator: Option<&'d SignatureSnapshotValidator>,
    ) -> Self {
        let cf = |name| {
            db.cf_handle(name)
                .expect("StateDb::open creates every family of MAP_NAMES")
        };
        Self {
            db,
            validator,
            sources: cf(tables::SIGNATURE_SOURCES),
            versions: cf(tables::SIGNATURE_SOURCE_VERSIONS),
            archives: cf(tables::SIGNATURE_SOURCE_ARCHIVES),
            rule_sets: cf(tables::SIGNATURE_RULE_SETS),
            endpoint_results: cf(tables::SIGNATURE_ENDPOINT_RESULTS),
            attempts: cf(tables::SIGNATURE_CONVERSION_ATTEMPTS),
            endpoint_revision: cf(tables::ENDPOINT_TARGET_REVISION),
            overrides: cf(tables::SIGNATURE_RULE_OVERRIDES),
            revision: cf(tables::SIGNATURE_PUSH_REVISION),
            status: cf(tables::SIGNATURE_STATUS),
            daily: cf(tables::SIGNATURE_TRUNCATION_SUMS),
            meta: cf(tables::META),
        }
    }

    /// Runs `body` in a transaction and commits it, running both again
    /// while the commit conflicts with a concurrent write. An error `body`
    /// returns ends the operation with nothing written.
    fn run<T>(&self, what: &str, mut body: impl FnMut(&Txn<'d>) -> Result<T>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = Txn::begin(self.db);
            let value = body(&txn)?;
            txn.commit().with_context(|| format!("failed to {what}"))?;
            Ok(value)
        })
    }

    fn source_for_update(&self, txn: &Txn<'d>, source: SignatureSource) -> Result<SourceRow> {
        let row = txn
            .get_for_update_cf(self.sources, source_key(source), EXCLUSIVE)
            .context("cannot read signature source")?;
        #[cfg(test)]
        tests::AFTER_SOURCE_READ.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook();
            }
        });
        row.map_or_else(|| Ok(SourceRow::default()), |value| deserialize(&value))
    }

    fn put_source(&self, txn: &Txn<'d>, source: SignatureSource, row: &SourceRow) -> Result<()> {
        txn.put_cf(self.sources, source_key(source), serialize(row)?)
            .context("cannot write signature source")
    }

    /// Sets the enabled flag of `source` within `txn`, returning whether it
    /// changed. Enabling removes the conversion attempts and the given-up
    /// mark of the applied version.
    fn set_enabled(&self, txn: &Txn<'d>, source: SignatureSource, enabled: bool) -> Result<bool> {
        let mut row = self.source_for_update(txn, source)?;
        if row.enabled == enabled {
            return Ok(false);
        }
        if is_sigma(source) && row.applied.is_some() {
            self.raise_endpoint_revision(txn)?;
        }
        if enabled && let Some(applied) = row.applied {
            self.delete_attempts(txn, applied)?;
        }
        row.enabled = enabled;
        self.put_source(txn, source, &row)?;
        Ok(true)
    }

    fn version_for_update(&self, txn: &Txn<'d>, id: u64) -> Result<Option<SignatureVersion>> {
        txn.get_for_update_cf(self.versions, id.to_be_bytes(), EXCLUSIVE)
            .context("cannot read signature version")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    /// Reads version `id` for update, refusing an unknown id or a state not
    /// in `allowed`.
    fn version_in(
        &self,
        txn: &Txn<'d>,
        id: u64,
        allowed: &[SignatureVersionState],
    ) -> Result<SignatureVersion> {
        let version = self
            .version_for_update(txn, id)?
            .ok_or(SignatureError::UnknownVersion { version_id: id })?;
        if !allowed.contains(&version.state) {
            return Err(SignatureError::InvalidState {
                version_id: id,
                state: version.state,
            }
            .into());
        }
        Ok(version)
    }

    fn put_version(&self, txn: &Txn<'d>, version: &SignatureVersion) -> Result<()> {
        txn.put_cf(self.versions, version.id.to_be_bytes(), serialize(version)?)
            .context("cannot write signature version")
    }

    fn put_rule_set(&self, txn: &Txn<'d>, id: u64, rule_set: &[u8]) -> Result<()> {
        txn.put_cf(self.rule_sets, id.to_be_bytes(), rule_set)
            .context("cannot write signature rule set")
    }

    fn put_endpoint_result(
        &self,
        txn: &Txn<'d>,
        version: &SignatureVersion,
        result: Option<&EndpointTargetResult>,
    ) -> Result<()> {
        if let Some(result) = result {
            if !is_sigma(version.source) {
                return Err(SignatureError::InvalidEndpointSource.into());
            }
            if !result.rules.is_sorted_by(|a, b| {
                (a.rule_id.as_bytes(), a.senta_kind) < (b.rule_id.as_bytes(), b.senta_kind)
            }) {
                return Err(SignatureError::InvalidEndpointOrder.into());
            }
            txn.put_cf(
                self.endpoint_results,
                version.id.to_be_bytes(),
                serialize(result)?,
            )
            .context("cannot write endpoint target result")
        } else {
            txn.delete_cf(self.endpoint_results, version.id.to_be_bytes())
                .context("cannot delete endpoint target result")
        }
    }

    fn raise_endpoint_revision(&self, txn: &Txn<'d>) -> Result<()> {
        let current = txn
            .get_for_update_cf(self.endpoint_revision, PUSH_REVISION_KEY, EXCLUSIVE)
            .context("cannot read endpoint target revision")?
            .map_or(Ok(0), |bytes| u64_of(&bytes))?;
        let next = current
            .checked_add(1)
            .context("endpoint target revision overflows")?;
        txn.put_cf(
            self.endpoint_revision,
            PUSH_REVISION_KEY,
            next.to_be_bytes(),
        )
        .context("cannot write endpoint target revision")
    }

    fn attempts_for_update(&self, txn: &Txn<'d>, id: u64) -> Result<Option<AttemptRow>> {
        txn.get_for_update_cf(self.attempts, id.to_be_bytes(), EXCLUSIVE)
            .context("cannot read signature conversion attempts")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    /// Writes the attempts of version `id`, or deletes the row if it would
    /// hold neither an attempt nor a given-up mark.
    fn put_attempts(&self, txn: &Txn<'d>, id: u64, row: &AttemptRow) -> Result<()> {
        if row.begun == 0 && row.given_up.is_none() {
            return self.delete_attempts(txn, id);
        }
        txn.put_cf(self.attempts, id.to_be_bytes(), serialize(row)?)
            .context("cannot write signature conversion attempts")
    }

    /// Deletes the attempts of version `id` and its given-up mark.
    fn delete_attempts(&self, txn: &Txn<'d>, id: u64) -> Result<()> {
        txn.delete_cf(self.attempts, id.to_be_bytes())
            .context("cannot delete signature conversion attempts")
    }

    /// Records the failed reconversion of `version` on its source, which it
    /// disables if `disable` is set. Returns the new push revision if that
    /// turned the source off, which raises it.
    fn put_failed_reconversion(
        &self,
        txn: &Txn<'d>,
        version: SignatureVersion,
        converter_version: &str,
        reason: &str,
        time: Timestamp,
        disable: bool,
    ) -> Result<Option<u64>> {
        let source = version.source;
        let mut row = self.source_for_update(txn, source)?;
        let turned_off = disable && row.enabled;
        row.enabled &= !disable;
        row.last_reconversion = Some(SignatureReconversion {
            time,
            version_id: version.id,
            previous_converter_version: version.converter_version,
            attempted_converter_version: converter_version.to_owned(),
            outcome: SignatureReconversionOutcome::Failed {
                reason: reason.to_owned(),
            },
        });
        self.put_source(txn, source, &row)?;
        if !turned_off {
            return Ok(None);
        }
        if is_sigma(source) && row.applied.is_some() {
            self.raise_endpoint_revision(txn)?;
        }
        self.raise_revision(txn).map(Some)
    }

    /// Moves a `Converting` version to `Failed` with `reason`.
    fn put_failed_conversion(
        &self,
        txn: &Txn<'d>,
        mut version: SignatureVersion,
        reason: &str,
    ) -> Result<()> {
        let source = version.source;
        let mut row = self.source_for_update(txn, source)?;
        version.failure_reason = Some(reason.to_owned());
        self.retire(txn, &mut row, version, Retired::Failed)?;
        self.put_source(txn, source, &row)
    }

    /// Deletes the archive, rule set and endpoint result of version `id`.
    fn delete_bytes(&self, txn: &Txn<'d>, id: u64) -> Result<()> {
        let key = id.to_be_bytes();
        txn.delete_cf(self.archives, key)
            .context("cannot delete signature archive")?;
        txn.delete_cf(self.endpoint_results, key)
            .context("cannot delete endpoint target result")?;
        txn.delete_cf(self.rule_sets, key)
            .context("cannot delete signature rule set")
    }

    /// Deletes version `id`: its record, archive, rule set and conversion
    /// attempts.
    fn delete_version(&self, txn: &Txn<'d>, id: u64) -> Result<()> {
        txn.delete_cf(self.versions, id.to_be_bytes())
            .context("cannot delete signature version")?;
        self.delete_attempts(txn, id)?;
        self.delete_bytes(txn, id)
    }

    /// Moves `version` to `Failed` or `Discarded`, dropping its archive, rule
    /// set and conversion attempts and deleting the source's earlier version
    /// of that state.
    fn retire(
        &self,
        txn: &Txn<'d>,
        row: &mut SourceRow,
        mut version: SignatureVersion,
        retired: Retired,
    ) -> Result<()> {
        let (slot, state) = match retired {
            Retired::Failed => (&mut row.failed, SignatureVersionState::Failed),
            Retired::Discarded => (&mut row.discarded, SignatureVersionState::Discarded),
        };
        if let Some(earlier) = slot.replace(version.id)
            && earlier != version.id
        {
            self.delete_version(txn, earlier)?;
        }
        version.state = state;
        self.delete_attempts(txn, version.id)?;
        self.delete_bytes(txn, version.id)?;
        self.put_version(txn, &version)
    }

    /// Raises the push revision by one within `txn`, returning the new value.
    ///
    /// Every revision bump writes this key, so a concurrent commit conflicts
    /// and the loser reruns the mutation and its validation.
    fn raise_revision(&self, txn: &Txn<'d>) -> Result<u64> {
        let current = txn
            .get_for_update_cf(self.revision, PUSH_REVISION_KEY, EXCLUSIVE)
            .context("cannot read signature push revision")?
            .map_or(Ok(0), |value| u64_of(&value))?;
        let next = current
            .checked_add(1)
            .context("signature push revision overflows")?;
        txn.put_cf(self.revision, PUSH_REVISION_KEY, next.to_be_bytes())
            .context("cannot write signature push revision")?;
        if let Some(validate) = self.validator {
            let read = txn.snapshot_read();
            // Direct DB reads use the same snapshot as the transaction and
            // exclude its pending writes. Transaction reads overlay them.
            let before = self.read_snapshot(
                self.db,
                &read,
                self.db
                    .iterator_cf_opt(self.sources, txn.snapshot_read(), IteratorMode::Start),
                self.db
                    .iterator_cf_opt(self.overrides, txn.snapshot_read(), IteratorMode::Start),
                current,
            )?;
            let after = self.read_snapshot(
                &txn.0,
                &read,
                txn.iterator_cf(self.sources, IteratorMode::Start),
                txn.iterator_cf(self.overrides, IteratorMode::Start),
                next,
            )?;
            validate(&before, &after).map_err(|reason| SignatureSnapshotRejection { reason })?;
        }
        Ok(next)
    }

    fn read_snapshot<D: DBAccess>(
        &self,
        db: &D,
        read: &ReadOptions,
        sources: DBIteratorWithThreadMode<'_, D>,
        overrides: DBIteratorWithThreadMode<'_, D>,
        revision: u64,
    ) -> Result<SignatureRules> {
        let mut sets = Vec::new();
        for entry in sources {
            let (key, value) = entry.context("cannot read signature sources")?;
            let row: SourceRow = deserialize(&value)?;
            let Some(id) = row.applied.filter(|_| row.enabled) else {
                continue;
            };
            let version = db
                .get_cf_opt(self.versions, id.to_be_bytes(), read)
                .with_context(|| format!("cannot read applied signature version {id}"))?
                .with_context(|| format!("applied signature version {id} is missing"))?;
            let version: SignatureVersion = deserialize(&version)?;
            let rules = db
                .get_cf_opt(self.rule_sets, id.to_be_bytes(), read)
                .with_context(|| format!("cannot read signature rule set for version {id}"))?
                .with_context(|| format!("signature rule set for version {id} is missing"))?;
            sets.push(SignatureRuleSet {
                source: source_of(&key)?,
                source_version: version.source_version,
                converter_version: version.converter_version.with_context(|| {
                    format!("applied signature version {id} has no converter version")
                })?,
                rules,
            });
        }
        Ok(SignatureRules {
            revision,
            sets,
            disabled_rules: disabled_rules(overrides)?,
        })
    }

    /// Allocates a version id within `txn`.
    fn next_version_id(&self, txn: &Txn<'d>) -> Result<u64> {
        let last = txn
            .get_for_update_cf(self.meta, tables::SIGNATURE_VERSION_ID_COUNTER, EXCLUSIVE)
            .context("cannot read signature version id counter")?
            .map_or(Ok(0), |value| u64_of(&value))?;
        let id = last
            .checked_add(1)
            .context("signature version ids are exhausted")?;
        txn.put_cf(
            self.meta,
            tables::SIGNATURE_VERSION_ID_COUNTER,
            id.to_be_bytes(),
        )
        .context("cannot write signature version id counter")?;
        Ok(id)
    }

    fn versions(&self) -> Result<Vec<SignatureVersion>> {
        self.db
            .iterator_cf(self.versions, IteratorMode::Start)
            .map(|entry| {
                let (_, value) = entry.context("cannot read signature versions")?;
                deserialize(&value)
            })
            .collect()
    }

    fn get_bytes(&self, cf: &ColumnFamily, id: u64, what: &str) -> Result<Option<Vec<u8>>> {
        self.db
            .get_cf(cf, id.to_be_bytes())
            .with_context(|| format!("cannot read signature {what}"))
    }
}

impl Store {
    fn signature_families(&self) -> Families<'_> {
        Families::open(
            self.states.db(),
            self.signature_snapshot_validator.as_deref(),
        )
    }

    /// Sets the policy for mutations that advance the signature push revision.
    ///
    /// The policy sees the snapshot at the start of the attempt and the
    /// snapshot of the pending changes, including the proposed revision.
    /// Each lists compiled rule sets of enabled sources with an applied
    /// version, in source-key order, and every disabled-rule override,
    /// including overrides of disabled sources. The caller measures frames
    /// and decides the budget, and may accept a change that only shrinks an
    /// already oversized snapshot.
    ///
    /// A rejection comes back from the mutation as a
    /// [`SignatureSnapshotRejection`] and discards that mutation. The policy
    /// may run concurrently, and again after a commit conflict, so it must
    /// be side-effect-free. `None` clears it.
    pub fn set_signature_snapshot_validator(
        &mut self,
        validator: Option<Box<SignatureSnapshotValidator>>,
    ) {
        self.signature_snapshot_validator = validator;
    }

    /// Stores a received version of a signature source as `Converting`,
    /// with its archive, and returns its new id.
    ///
    /// Several versions of one source may be `Converting` at once. The
    /// source's enabled flag plays no part.
    ///
    /// # Errors
    ///
    /// Returns an error, and stores nothing, if the database operation
    /// fails. Returns a [`SignatureError`] inside the error, and stores
    /// nothing, checked in this order:
    ///
    /// - [`SignatureError::AlreadyPresent`] if the content digest is that of
    ///   the source's applied or staged version, naming that version, the
    ///   applied one if both;
    /// - [`SignatureError::OlderThanApplied`] if the order key is earlier
    ///   than the applied version's.
    pub fn ingest_signature_version(&self, new: &NewSignatureVersion<'_>) -> Result<u64> {
        let f = self.signature_families();
        f.run("store a signature version", |txn| {
            let row = f.source_for_update(txn, new.source)?;
            let applied = row
                .applied
                .map(|id| f.version_for_update(txn, id))
                .transpose()?
                .flatten();
            let staged = row
                .staged
                .map(|id| f.version_for_update(txn, id))
                .transpose()?
                .flatten();
            if let Some(present) = [&applied, &staged]
                .into_iter()
                .flatten()
                .find(|v| v.content_digest == new.content_digest)
            {
                return Err(SignatureError::AlreadyPresent {
                    version_id: present.id,
                }
                .into());
            }
            if let Some(applied) = &applied
                && new.order_key.is_earlier_than(&applied.order_key)
            {
                return Err(SignatureError::OlderThanApplied {
                    applied_version_id: applied.id,
                }
                .into());
            }
            let id = f.next_version_id(txn)?;
            let version = SignatureVersion {
                id,
                source: new.source,
                source_version: new.source_version.to_owned(),
                order_key: new.order_key,
                fetch_label: new.fetch_label.map(ToOwned::to_owned),
                converter_version: None,
                origin: new.origin,
                fetched_url: new.fetched_url.map(ToOwned::to_owned),
                archive_sha256: new.archive_sha256,
                content_digest: new.content_digest.to_vec(),
                received_at: new.received_at,
                state: SignatureVersionState::Converting,
                failure_reason: None,
                summary: None,
                applied_at: None,
            };
            f.put_version(txn, &version)?;
            txn.put_cf(f.archives, id.to_be_bytes(), new.archive)
                .context("cannot write signature archive")?;
            Ok(id)
        })
    }

    /// Records the successful conversion of a `Converting` version: it
    /// becomes `Staged` with the converter version, rule set and summary,
    /// and optional endpoint target result, and its conversion attempts are
    /// removed. The source's previously staged version, if any, becomes
    /// `Discarded`.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is not `Converting`, the endpoint result is for a non-Sigma
    /// source, or its rule keys are not strictly ascending.
    pub fn complete_signature_conversion(
        &self,
        version_id: u64,
        converter_version: &str,
        rule_set: &[u8],
        summary: &str,
        endpoint_target: Option<&EndpointTargetResult>,
    ) -> Result<()> {
        let f = self.signature_families();
        f.run("record a signature conversion", |txn| {
            let mut version =
                f.version_in(txn, version_id, &[SignatureVersionState::Converting])?;
            f.put_endpoint_result(txn, &version, endpoint_target)?;
            let mut row = f.source_for_update(txn, version.source)?;
            if let Some(previous) = row.staged.take()
                && previous != version_id
            {
                let previous = f
                    .version_for_update(txn, previous)?
                    .ok_or_else(|| anyhow!("staged signature version {previous} is missing"))?;
                f.retire(txn, &mut row, previous, Retired::Discarded)?;
            }
            row.staged = Some(version_id);
            version.state = SignatureVersionState::Staged;
            version.converter_version = Some(converter_version.to_owned());
            version.summary = Some(summary.to_owned());
            f.delete_attempts(txn, version_id)?;
            f.put_version(txn, &version)?;
            f.put_rule_set(txn, version_id, rule_set)?;
            f.put_source(txn, version.source, &row)
        })
    }

    /// Records the failed conversion of a `Converting` version: it becomes
    /// `Failed` with `reason` and loses its archive and conversion attempts,
    /// and the source's earlier `Failed` version, if any, is deleted.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is not `Converting`.
    pub fn fail_signature_conversion(&self, version_id: u64, reason: &str) -> Result<()> {
        let f = self.signature_families();
        f.run("record a signature conversion failure", |txn| {
            let version = f.version_in(txn, version_id, &[SignatureVersionState::Converting])?;
            f.put_failed_conversion(txn, version, reason)
        })
    }

    /// Records that a conversion of a `Converting` version, or a reconversion
    /// of an `Applied`, `Kept` or `Staged` one, begins with
    /// `converter_version`, unless two attempts were already begun with it.
    ///
    /// The caller records an attempt before it starts the converter, so an
    /// attempt whose process ended counts too. Attempts with another converter
    /// version do not count: they are dropped, with a given-up mark for it.
    /// A mark for `converter_version` itself is kept and does not stop the
    /// attempt; the caller reads it with
    /// [`signature_version_given_up`](Self::signature_version_given_up).
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is in another state.
    pub fn begin_signature_conversion_attempt(
        &self,
        version_id: u64,
        converter_version: &str,
    ) -> Result<SignatureConversionAttempt> {
        let f = self.signature_families();
        f.run("begin a signature conversion attempt", |txn| {
            f.version_in(txn, version_id, ATTEMPTABLE)?;
            let mut row = f
                .attempts_for_update(txn, version_id)?
                .filter(|row| row.converter_version == converter_version)
                .unwrap_or_else(|| AttemptRow::new(converter_version));
            if row.begun >= MAX_ATTEMPTS {
                return Ok(SignatureConversionAttempt::LimitReached);
            }
            row.begun += 1;
            f.put_attempts(txn, version_id, &row)?;
            Ok(SignatureConversionAttempt::Begun { count: row.begun })
        })
    }

    /// Withdraws the last begun conversion attempt of a version, for a caller
    /// that ended the conversion on purpose, and returns the number of
    /// attempts left. With no attempt begun it changes nothing and returns 0.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is `Failed` or `Discarded`.
    pub fn withdraw_signature_conversion_attempt(&self, version_id: u64) -> Result<u32> {
        let f = self.signature_families();
        f.run("withdraw a signature conversion attempt", |txn| {
            f.version_in(txn, version_id, ATTEMPTABLE)?;
            let Some(mut row) = f.attempts_for_update(txn, version_id)? else {
                return Ok(0);
            };
            let Some(left) = row.begun.checked_sub(1) else {
                return Ok(0);
            };
            row.begun = left;
            f.put_attempts(txn, version_id, &row)?;
            Ok(left)
        })
    }

    /// Gives up converting a version with `converter_version`.
    ///
    /// A `Converting` version becomes `Failed` with `reason`, as in
    /// [`fail_signature_conversion`](Self::fail_signature_conversion).
    ///
    /// For an `Applied`, `Kept` or `Staged` version the failed reconversion is
    /// recorded on its source with `reason` and `time`, and the version, left
    /// as it is, is marked as given up for `converter_version`; its attempts
    /// with that converter version are kept. Unlike
    /// [`fail_signature_reconversion`](Self::fail_signature_reconversion),
    /// this disables the source only if the version is the applied one.
    ///
    /// Returns the new push revision if an enabled source was disabled, which
    /// raises it, and `None` otherwise. Disabling a Sigma source also raises
    /// the endpoint target revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is `Failed` or `Discarded`. If the validator rejects the
    /// proposed snapshot, the error contains a [`SignatureSnapshotRejection`].
    pub fn give_up_signature_version(
        &self,
        version_id: u64,
        converter_version: &str,
        reason: &str,
        time: Timestamp,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        f.run("give up a signature version", |txn| {
            let version = f.version_in(txn, version_id, ATTEMPTABLE)?;
            if version.state == SignatureVersionState::Converting {
                f.put_failed_conversion(txn, version, reason)?;
                return Ok(None);
            }
            let mut row = f
                .attempts_for_update(txn, version_id)?
                .filter(|row| row.converter_version == converter_version)
                .unwrap_or_else(|| AttemptRow::new(converter_version));
            row.given_up = Some(reason.to_owned());
            f.put_attempts(txn, version_id, &row)?;
            let disable = version.state == SignatureVersionState::Applied;
            f.put_failed_reconversion(txn, version, converter_version, reason, time, disable)
        })
    }

    /// Returns the reason a version was given up with for
    /// `converter_version`, or `None` if it was not.
    ///
    /// A version given up while `Converting` is `Failed` and has no mark: its
    /// record holds the reason. A mark is gone once the version is reconverted
    /// successfully, deleted, `Failed` or `Discarded`, once an attempt, a
    /// failure or giving up is recorded with another converter version, and
    /// once the disabled source of an applied version is enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored row
    /// cannot be decoded.
    pub fn signature_version_given_up(
        &self,
        version_id: u64,
        converter_version: &str,
    ) -> Result<Option<String>> {
        let f = self.signature_families();
        let row: Option<AttemptRow> = f
            .get_bytes(f.attempts, version_id, "conversion attempts")?
            .map(|bytes| deserialize(&bytes))
            .transpose()?;
        Ok(row
            .filter(|row| row.converter_version == converter_version)
            .and_then(|row| row.given_up))
    }

    /// Discards a `Converting` or `Staged` version: it becomes `Discarded`
    /// and loses its archive, rule set and conversion attempts; the source's
    /// earlier `Discarded` version, if any, is deleted. Discarding the staged
    /// version leaves the source's staged slot empty, and discarding a
    /// `Converting` one leaves the staged version as it is.
    ///
    /// The result of a conversion still running for a discarded version is
    /// refused, as the version is no longer `Converting`.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is neither `Converting` nor `Staged`.
    pub fn discard_signature_version(&self, version_id: u64) -> Result<()> {
        let f = self.signature_families();
        f.run("discard a signature version", |txn| {
            let version = f.version_in(
                txn,
                version_id,
                &[
                    SignatureVersionState::Converting,
                    SignatureVersionState::Staged,
                ],
            )?;
            let source = version.source;
            let mut row = f.source_for_update(txn, source)?;
            if row.staged == Some(version_id) {
                row.staged = None;
            }
            f.retire(txn, &mut row, version, Retired::Discarded)?;
            f.put_source(txn, source, &row)
        })
    }

    /// Applies a `Staged` or `Kept` version of its source and returns the
    /// new push revision.
    ///
    /// The version becomes `Applied` and leaves the staged slot or the kept
    /// list. The previously applied version, if any, becomes `Kept` at the
    /// front of the kept list, and a version the list's limit of two cuts
    /// off is deleted with its archive, rule set and endpoint result.
    /// Applying a `Kept` version is a rollback; no order key is compared.
    /// The caller's `applied_at` replaces the version's latest apply time.
    /// Applying an enabled Sigma source also raises the endpoint target revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is neither `Staged` nor `Kept`. If the validator rejects
    /// the proposed snapshot, the error contains a [`SignatureSnapshotRejection`].
    pub fn apply_signature_version(&self, version_id: u64, applied_at: Timestamp) -> Result<u64> {
        let f = self.signature_families();
        f.run("apply a signature version", |txn| {
            let mut version = f.version_in(
                txn,
                version_id,
                &[SignatureVersionState::Staged, SignatureVersionState::Kept],
            )?;
            let source = version.source;
            let mut row = f.source_for_update(txn, source)?;
            if row.staged == Some(version_id) {
                row.staged = None;
            }
            row.kept.retain(|id| *id != version_id);
            if let Some(previous) = row.applied.replace(version_id) {
                let mut previous = f
                    .version_for_update(txn, previous)?
                    .ok_or_else(|| anyhow!("applied signature version {previous} is missing"))?;
                previous.state = SignatureVersionState::Kept;
                f.put_version(txn, &previous)?;
                row.kept.insert(0, previous.id);
            }
            for cut in row.kept.split_off(row.kept.len().min(MAX_KEPT)) {
                f.delete_version(txn, cut)?;
            }
            version.state = SignatureVersionState::Applied;
            version.applied_at = Some(applied_at);
            if is_sigma(source) && row.enabled {
                f.raise_endpoint_revision(txn)?;
            }
            f.put_version(txn, &version)?;
            f.put_source(txn, source, &row)?;
            f.raise_revision(txn)
        })
    }

    /// Records the successful reconversion of an `Applied`, `Kept` or
    /// `Staged` version: its converter version, rule set and summary are
    /// replaced, including the optional endpoint target result, and its
    /// conversion attempts and given-up mark are removed. Its state is kept,
    /// and the reconversion is recorded on its source.
    ///
    /// Returns the new push revision if the version is the applied one,
    /// which raises it, and `None` otherwise. An applied, enabled Sigma
    /// source also raises the endpoint target revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is in another state, the endpoint result is for a non-Sigma
    /// source, or its rule keys are not strictly ascending. If the validator
    /// rejects the proposed snapshot, the error contains a
    /// [`SignatureSnapshotRejection`].
    pub fn complete_signature_reconversion(
        &self,
        version_id: u64,
        success: &SignatureReconversionSuccess<'_>,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        f.run("record a signature reconversion", |txn| {
            let mut version = f.version_in(txn, version_id, RECONVERTIBLE)?;
            f.put_endpoint_result(txn, &version, success.endpoint_target)?;
            let mut row = f.source_for_update(txn, version.source)?;
            let previous_converter_version = version
                .converter_version
                .replace(success.converter_version.to_owned());
            version.summary = Some(success.summary.to_owned());
            row.last_reconversion = Some(SignatureReconversion {
                time: success.time,
                version_id,
                previous_converter_version,
                attempted_converter_version: success.converter_version.to_owned(),
                outcome: SignatureReconversionOutcome::Succeeded {
                    previous_rule_count: success.previous_rule_count,
                    rule_count: success.rule_count,
                },
            });
            f.delete_attempts(txn, version_id)?;
            f.put_version(txn, &version)?;
            f.put_rule_set(txn, version_id, success.rule_set)?;
            f.put_source(txn, version.source, &row)?;
            if version.state == SignatureVersionState::Applied {
                if is_sigma(version.source) && row.enabled {
                    f.raise_endpoint_revision(txn)?;
                }
                f.raise_revision(txn).map(Some)
            } else {
                Ok(None)
            }
        })
    }

    /// Records the failed reconversion of an `Applied`, `Kept` or `Staged`
    /// version with `converter_version`: the version's source is disabled,
    /// and the reconversion is recorded on it with the version's stored
    /// converter version and `reason`. Versions are left as they are, but the
    /// version's conversion attempts are removed, and so is its given-up mark
    /// if it is for another converter version.
    ///
    /// Returns the new push revision if the source was enabled, which
    /// raises it, and `None` otherwise. Disabling a Sigma source with an
    /// applied version also raises the endpoint target revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails, or with a [`SignatureError`] inside if the version does not
    /// exist or is in another state. If the validator rejects the proposed
    /// snapshot, the error contains a [`SignatureSnapshotRejection`].
    pub fn fail_signature_reconversion(
        &self,
        version_id: u64,
        converter_version: &str,
        reason: &str,
        time: Timestamp,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        f.run("record a signature reconversion failure", |txn| {
            let version = f.version_in(txn, version_id, RECONVERTIBLE)?;
            if let Some(mut row) = f.attempts_for_update(txn, version_id)? {
                row.begun = 0;
                if row.converter_version != converter_version {
                    row.given_up = None;
                }
                f.put_attempts(txn, version_id, &row)?;
            }
            f.put_failed_reconversion(txn, version, converter_version, reason, time, true)
        })
    }

    /// Turns a signature source on or off; its versions are left as they
    /// are, and enabling needs no applied version. Enabling a disabled source
    /// removes the conversion attempts and the given-up mark of its applied
    /// version.
    ///
    /// Returns the new push revision if the flag changed, which raises it,
    /// and `None` if it already had the value.
    /// Changing a Sigma source with an applied version also raises the
    /// endpoint target revision.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails or the validator rejects the proposal, in which case the
    /// error contains a [`SignatureSnapshotRejection`].
    pub fn set_signature_source_enabled(
        &self,
        source: SignatureSource,
        enabled: bool,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        f.run("set a signature source's enabled flag", |txn| {
            if !f.set_enabled(txn, source, enabled)? {
                return Ok(None);
            }
            f.raise_revision(txn).map(Some)
        })
    }

    /// Sets a signature source's enabled flag within `txn`, returning
    /// whether it changed. The push revision is left to the caller.
    pub(crate) fn set_signature_source_enabled_in(
        &self,
        txn: &Txn<'_>,
        source: SignatureSource,
        enabled: bool,
    ) -> Result<bool> {
        self.signature_families().set_enabled(txn, source, enabled)
    }

    /// Raises the signature push revision by one within `txn`, running the
    /// snapshot validator, and returns the new value.
    pub(crate) fn raise_signature_push_revision_in(&self, txn: &Txn<'_>) -> Result<u64> {
        self.signature_families().raise_revision(txn)
    }

    /// Turns a signature rule off, recording `account` and `time`.
    ///
    /// Returns the new push revision if the rule was on, which raises it,
    /// and `None` if it was already off, in which case the account and
    /// time stored first are kept.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails or the validator rejects the proposal, in which case the
    /// error contains a [`SignatureSnapshotRejection`].
    pub fn disable_signature_rule(
        &self,
        source: SignatureSource,
        rule_id: &str,
        account: &str,
        time: Timestamp,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        let key = override_key(source, rule_id);
        f.run("turn a signature rule off", |txn| {
            if txn
                .get_for_update_cf(f.overrides, &key, EXCLUSIVE)
                .context("cannot read signature rule override")?
                .is_some()
            {
                return Ok(None);
            }
            let row = OverrideRow {
                account: account.to_owned(),
                time,
            };
            txn.put_cf(f.overrides, &key, serialize(&row)?)
                .context("cannot write signature rule override")?;
            f.raise_revision(txn).map(Some)
        })
    }

    /// Turns a signature rule back on.
    ///
    /// Returns the new push revision if the rule was off, which raises it,
    /// and `None` if it was not.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails or the validator rejects the proposal, in which case the
    /// error contains a [`SignatureSnapshotRejection`].
    pub fn enable_signature_rule(
        &self,
        source: SignatureSource,
        rule_id: &str,
    ) -> Result<Option<u64>> {
        let f = self.signature_families();
        let key = override_key(source, rule_id);
        f.run("turn a signature rule on", |txn| {
            if txn
                .get_for_update_cf(f.overrides, &key, EXCLUSIVE)
                .context("cannot read signature rule override")?
                .is_none()
            {
                return Ok(None);
            }
            txn.delete_cf(f.overrides, &key)
                .context("cannot delete signature rule override")?;
            f.raise_revision(txn).map(Some)
        })
    }

    /// Returns every signature rule turned off, with who turned it off and
    /// when, ordered by source, then rule id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored row
    /// cannot be decoded.
    pub fn signature_rule_overrides(&self) -> Result<Vec<SignatureRuleOverride>> {
        let f = self.signature_families();
        f.db.iterator_cf(f.overrides, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read signature rule overrides")?;
                let (source, rule_id) = override_of(&key)?;
                let row: OverrideRow = deserialize(&value)?;
                Ok(SignatureRuleOverride {
                    source,
                    rule_id,
                    account: row.account,
                    time: row.time,
                })
            })
            .collect()
    }

    /// Returns every signature rule turned off as its source and rule id,
    /// the shape of [`SignatureRules::disabled_rules`], ordered by source,
    /// then rule id.
    ///
    /// [`SignatureRules::disabled_rules`]: review_protocol::types::SignatureRules::disabled_rules
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored key
    /// cannot be decoded.
    pub fn signature_disabled_rules(&self) -> Result<Vec<(SignatureSource, String)>> {
        let f = self.signature_families();
        disabled_rules(f.db.iterator_cf(f.overrides, IteratorMode::Start))
    }

    /// Returns the push revision of the signature rule sets; 0 before any
    /// operation raised it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored value
    /// cannot be decoded.
    pub fn signature_push_revision(&self) -> Result<u64> {
        let f = self.signature_families();
        f.db.get_cf(f.revision, PUSH_REVISION_KEY)
            .context("cannot read signature push revision")?
            .map_or(Ok(0), |value| u64_of(&value))
    }

    /// Returns a version's endpoint target result, or none if it has none.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the result fails.
    pub fn signature_endpoint_target_result(
        &self,
        version_id: u64,
    ) -> Result<Option<EndpointTargetResult>> {
        let f = self.signature_families();
        f.get_bytes(f.endpoint_results, version_id, "endpoint target result")?
            .map(|bytes| deserialize(&bytes))
            .transpose()
    }

    /// Returns the endpoint target revision, initially zero.
    ///
    /// # Errors
    /// Returns an error if reading or decoding the revision fails.
    pub fn endpoint_target_revision(&self) -> Result<u64> {
        let f = self.signature_families();
        f.db.get_cf(f.endpoint_revision, PUSH_REVISION_KEY)
            .context("cannot read endpoint target revision")?
            .map_or(Ok(0), |bytes| u64_of(&bytes))
    }

    /// Returns all endpoint pack inputs from one database snapshot.
    ///
    /// # Errors
    /// Returns an error if reading or decoding an input fails.
    pub fn endpoint_view(&self) -> Result<EndpointView> {
        let f = self.signature_families();
        let snapshot = f.db.snapshot();
        let revision = |cf| -> Result<u64> {
            snapshot
                .get_cf(cf, PUSH_REVISION_KEY)
                .context("cannot read endpoint view revision")?
                .map_or(Ok(0), |bytes| u64_of(&bytes))
        };
        let mut view = EndpointView {
            signature_push_revision: revision(f.revision)?,
            endpoint_target_revision: revision(f.endpoint_revision)?,
            disabled_rules: disabled_rules(snapshot.iterator_cf(f.overrides, IteratorMode::Start))?,
            sources: Vec::new(),
        };
        #[cfg(test)]
        tests::AFTER_SOURCE_READ.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook();
            }
        });
        for entry in snapshot.iterator_cf(f.sources, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read endpoint view sources")?;
            let source = source_of(&key)?;
            let row: SourceRow = deserialize(&value)?;
            let Some(id) = row.applied.filter(|_| row.enabled && is_sigma(source)) else {
                continue;
            };
            let bytes = snapshot
                .get_cf(f.versions, id.to_be_bytes())
                .with_context(|| format!("cannot read endpoint view version {id}"))?
                .with_context(|| format!("endpoint view version {id} is missing"))?;
            let version: SignatureVersion = deserialize(&bytes)?;
            let endpoint_target = snapshot
                .get_cf(f.endpoint_results, id.to_be_bytes())
                .with_context(|| format!("cannot read endpoint result {id}"))?
                .map(|bytes| deserialize(&bytes))
                .transpose()?;
            view.sources.push(EndpointViewSource {
                source,
                version_id: id,
                source_version: version.source_version,
                converter_version: version
                    .converter_version
                    .context("applied version has no converter version")?,
                applied_at: version
                    .applied_at
                    .context("applied version has no apply time")?,
                endpoint_target,
            });
        }
        Ok(view)
    }

    /// Returns the state of a signature source; a source with no record is
    /// disabled with no versions.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored row
    /// cannot be decoded.
    pub fn signature_source(&self, source: SignatureSource) -> Result<SignatureSourceState> {
        let f = self.signature_families();
        let row: SourceRow =
            f.db.get_cf(f.sources, source_key(source))
                .context("cannot read signature source")?
                .map_or_else(|| Ok(SourceRow::default()), |value| deserialize(&value))?;
        Ok(row.into_state(source))
    }

    /// Returns the record of a signature source version, without its
    /// archive and rule set, or `None` if no version has the id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored
    /// record cannot be decoded.
    pub fn signature_version(&self, version_id: u64) -> Result<Option<SignatureVersion>> {
        let f = self.signature_families();
        f.db.get_cf(f.versions, version_id.to_be_bytes())
            .context("cannot read signature version")?
            .map(|value| deserialize(&value))
            .transpose()
    }

    /// Returns the original archive of a signature source version, or
    /// `None` if it has none: it does not exist, or is `Failed` or
    /// `Discarded`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn signature_archive(&self, version_id: u64) -> Result<Option<Vec<u8>>> {
        let f = self.signature_families();
        f.get_bytes(f.archives, version_id, "archive")
    }

    /// Returns the serialized rule set of a signature source version, or
    /// `None` if it has none: it does not exist, has not been converted, or
    /// is `Failed` or `Discarded`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn signature_rule_set(&self, version_id: u64) -> Result<Option<Vec<u8>>> {
        let f = self.signature_families();
        f.get_bytes(f.rule_sets, version_id, "rule set")
    }

    /// Returns the record of every stored version of a signature source,
    /// ordered by id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn signature_versions_of_source(
        &self,
        source: SignatureSource,
    ) -> Result<Vec<SignatureVersion>> {
        let mut versions = self.signature_families().versions()?;
        versions.retain(|v| v.source == source);
        Ok(versions)
    }

    /// Returns the record of every stored signature source version in
    /// `state`, of any source, ordered by id.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn signature_versions_in_state(
        &self,
        state: SignatureVersionState,
    ) -> Result<Vec<SignatureVersion>> {
        let mut versions = self.signature_families().versions()?;
        versions.retain(|v| v.state == state);
        Ok(versions)
    }

    /// Stores the signature status report a Semi-supervised Engine instance
    /// sent and when it was received, replacing the one stored before, and
    /// adds each of its `truncated` counts to the daily sum of the UTC date
    /// of its window's start, the customer, its model and its
    /// [`TruncationKey`], saturating at `u64::MAX`.
    ///
    /// The customer is that of the applied profile of the instance's node at
    /// the time the report is stored, also for the counts from before the
    /// node moved to it. The counts of a node with no applied profile are
    /// added to no sum.
    ///
    /// The report is stored whole, its loaded rule sets and indicator lists
    /// with their load errors included. Counts of one key from different
    /// engine instances of one customer and from different origins add into
    /// one sum; those of two customers, a rule and an indicator, or two
    /// indicators of one list that differ only in kind, never share one.
    ///
    /// The write is one transaction that reads the instance's agent row and
    /// its node for update, so a write racing the agent's removal or the
    /// node's move to another customer conflicts with it.
    ///
    /// # Errors
    ///
    /// Returns an error, and changes nothing, if the database operation
    /// fails. Returns an [`EngineDocumentError`] inside the error, and
    /// changes nothing, if the instance's agent row is missing or is not an
    /// [`AgentKind::SemiSupervised`] agent.
    pub fn set_signature_status_report(
        &self,
        instance: &ModelInstance,
        report: &SignatureStatusReport,
        received_at: Timestamp,
    ) -> Result<()> {
        let mut sums: BTreeMap<(Date, Vec<u8>), u64> = BTreeMap::new();
        for entry in &report.truncated {
            let date = Timestamp::from_nanosecond(i128::from(entry.window_start))
                .context("window start of a truncated count is out of range")?
                .to_zoned_datetime(TimeZone::UTC)
                .date();
            let sum = sums
                .entry((date, daily_key(entry.detection_model, &entry.key)?))
                .or_default();
            *sum = sum.saturating_add(entry.count);
        }
        let value = serialize(&SignatureStatus {
            report: report.clone(),
            received_at,
        })?;
        let agents = self.states.agents();
        let f = self.signature_families();
        let key = tables::engine_instance_key(instance.node_id, &instance.agent_key);
        f.run("store a signature status report", |txn| {
            if txn
                .get_for_update_cf(agents.raw().cf, &key, EXCLUSIVE)
                .context("cannot read agent")?
                .map(|value| Agent::from_key_value(&key, &value))
                .transpose()?
                .is_none_or(|agent| agent.kind != AgentKind::SemiSupervised)
            {
                return Err(EngineDocumentError::NotSemiSupervisedAgent {
                    node_id: instance.node_id,
                    agent_key: instance.agent_key.clone(),
                }
                .into());
            }
            txn.put_cf(f.status, &key, &value)
                .context("cannot write signature status")?;
            let Some(customer_id) = self.customer_of_report(&txn.0, instance.node_id)? else {
                return Ok(());
            };
            for ((date, key), count) in &sums {
                let mut daily = daily_prefix(*date, customer_id).to_vec();
                daily.extend(key);
                let stored = txn
                    .get_for_update_cf(f.daily, &daily, EXCLUSIVE)
                    .context("cannot read signature truncation daily sum")?
                    .map_or(Ok(0), |value| u64_of(&value))?;
                txn.put_cf(f.daily, &daily, stored.saturating_add(*count).to_be_bytes())
                    .context("cannot write signature truncation daily sum")?;
            }
            Ok(())
        })
    }

    /// Returns the last signature status report of an engine instance and
    /// when it was received, or `None` if none is stored.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or the stored
    /// report cannot be decoded.
    pub fn signature_status(&self, instance: &ModelInstance) -> Result<Option<SignatureStatus>> {
        let f = self.signature_families();
        f.db.get_cf(
            f.status,
            tables::engine_instance_key(instance.node_id, &instance.agent_key),
        )
        .context("cannot read signature status")?
        .map(|value| deserialize(&value))
        .transpose()
    }

    /// Returns every stored signature status report with its engine
    /// instance, ordered by node id, then agent key.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored row
    /// cannot be decoded.
    pub fn signature_statuses(&self) -> Result<Vec<(ModelInstance, SignatureStatus)>> {
        let f = self.signature_families();
        f.db.iterator_cf(f.status, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read signature statuses")?;
                let (node_id, agent_key) = key
                    .split_at_checked(4)
                    .context("signature status key is too short")?;
                let instance = ModelInstance {
                    node_id: u32::from_be_bytes(node_id.try_into()?),
                    agent_key: std::str::from_utf8(agent_key)
                        .context("signature status key is not UTF-8")?
                        .to_owned(),
                };
                Ok((instance, deserialize(&value)?))
            })
            .collect()
    }

    /// Returns the daily sums of the truncated detection counts of the UTC
    /// date `date` made for the customers `customer_ids`, or for all
    /// customers if `None`, ordered by model, then by stored key: rules before
    /// indicators, rules by source, then rule id, and indicators by list
    /// id length, list id, kind, then normalized value.
    ///
    /// The counts of a customer are those of the reports stored while the
    /// engine's node had an applied profile with the customer's id, also if
    /// the node belongs to another customer now. The counts of one model and
    /// one rule or indicator are added up over the customers read, saturating
    /// at `u64::MAX`. A customer listed twice counts once, one with no counts
    /// adds nothing, and an empty list gives no sums. The counts of nodes that
    /// had no applied profile are in no sum, not even with `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored row
    /// cannot be decoded.
    pub fn signature_truncation_daily(
        &self,
        date: Date,
        customer_ids: Option<&[u32]>,
    ) -> Result<Vec<SignatureTruncationDaily>> {
        let f = self.signature_families();
        let prefixes: BTreeSet<Vec<u8>> = match customer_ids {
            Some(ids) => ids
                .iter()
                .map(|id| daily_prefix(date, *id).to_vec())
                .collect(),
            None => BTreeSet::from([date_key(date).to_vec()]),
        };
        let snapshot = f.db.snapshot();
        let mut sums: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for prefix in &prefixes {
            for entry in
                snapshot.iterator_cf(f.daily, IteratorMode::From(prefix, Direction::Forward))
            {
                let (key, value) = entry.context("cannot read signature truncation daily sums")?;
                if !key.starts_with(prefix) {
                    break;
                }
                let (_, key) = key
                    .split_at_checked(DAILY_PREFIX_LEN)
                    .context("signature truncation daily key is too short")?;
                let sum = sums.entry(key.to_vec()).or_default();
                *sum = sum.saturating_add(u64_of(&value)?);
            }
        }
        sums.into_iter()
            .map(|(key, count)| daily_of(date, &key, count))
            .collect()
    }

    /// Deletes every daily sum of the truncated signature detection counts
    /// dated before the UTC date `before`, of every customer, and returns the
    /// number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error, and deletes nothing, if the database operation
    /// fails.
    pub fn prune_signature_truncation_daily(&self, before: Date) -> Result<usize> {
        let f = self.signature_families();
        let end = date_key(before);
        f.run("prune signature truncation daily sums", |txn| {
            let mut deleted = 0;
            for entry in txn.iterator_cf(f.daily, IteratorMode::Start) {
                let (key, _) = entry.context("cannot read signature truncation daily sums")?;
                if *key >= end[..] {
                    break;
                }
                txn.delete_cf(f.daily, &key)
                    .context("cannot delete signature truncation daily sum")?;
                deleted += 1;
            }
            Ok(deleted)
        })
    }

    /// Removes, in one transaction, the daily sums of the truncated signature
    /// detection counts and the stored exclusion reports made for customer
    /// `customer_id`, and returns how many of each it removed, respectively.
    ///
    /// A report goes by the customer it was stored for, not by the one its
    /// node belongs to now: one stored for this customer is removed also if
    /// the node has moved, and one stored for another customer stays. The
    /// last signature status report of each engine stays. A customer with
    /// neither is not an error.
    ///
    /// An engine whose node still belongs to the customer adds to its sums
    /// and stores its exclusion report again with its next reports.
    ///
    /// # Errors
    ///
    /// Returns an error, and removes nothing, if the database operation
    /// fails or a stored exclusion report cannot be decoded.
    pub fn remove_customer_engine_counts(&self, customer_id: u32) -> Result<(usize, usize)> {
        let f = self.signature_families();
        let reports = self.states.engine_exclusion_reports();
        let customer = customer_id.to_be_bytes();
        f.run("remove the engine counts of a customer", |txn| {
            let mut sums = 0;
            for entry in txn.iterator_cf(f.daily, IteratorMode::Start) {
                let (key, _) = entry.context("cannot read signature truncation daily sums")?;
                let (_, rest) = key
                    .split_at_checked(DATE_KEY_LEN)
                    .context("signature truncation daily key is too short")?;
                if !rest.starts_with(&customer) {
                    continue;
                }
                txn.delete_cf(f.daily, &key)
                    .context("cannot delete signature truncation daily sum")?;
                sums += 1;
            }
            Ok((sums, reports.delete_of_customer(txn, customer_id)?))
        })
    }
}
