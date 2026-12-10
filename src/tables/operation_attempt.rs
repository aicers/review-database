//! The `operation_attempt` table.
//!
//! This is the durable ledger of the package operations `REview` executes on
//! hosts. It exists so that a `REview` restart can tell which operation was in
//! flight, which build it had resolved to, and which compensation it still
//! owes.
//!
//! # Key spaces
//!
//! The column family holds the records and the three secondary indexes that
//! answer "is there a live operation for this?", "what is still owed?" and
//! "what has run out of time?". They are told apart by the first byte of the
//! key. A record key is the idempotency key, which is a non-empty UTF-8
//! string, and the largest lead byte UTF-8 defines is `0xf4`, so every byte
//! from [`RESERVED`] up is free for the indexes and an index key can never
//! collide with a record key.
//!
//! | First byte | Key space |
//! | --- | --- |
//! | below [`RESERVED`] | a record, keyed by its idempotency key |
//! | [`NON_TERMINAL`] | the non-terminal `(host, target, instance)` index |
//! | [`OWED_CLEANUP`] | the owed-cleanup `(target, host, instance)` index |
//! | [`EXPIRES_AT`] | the `expires_at` index |
//! | above [`EXPIRES_AT`] | reserved for further indexes |
//!
//! Each composite key is built by exactly one function, and every variable
//! length segment in it is length-prefixed, so `(host = "ab", target = "c")`
//! and `(host = "a", target = "bc")` cannot encode to the same bytes. Every
//! index entry holds the idempotency key of the row it points at as its value.
//!
//! # The latest pointer
//!
//! One more structure lives outside this column family: the latest pointer,
//! `(host, target, instance)` to an idempotency key, in a column family of
//! its own. It answers "which attempt is the current one for this triple",
//! which none of the three indexes above can, and it is overwritten by the
//! same transaction that stamps [`OperationAttempt::finalized_at`] — last
//! writer in transaction order wins, so nothing compares timestamps and there
//! is no tie to break.
//!
//! It is **not** the whole answer, and [`Table::latest_attempt`] rather than
//! the pointer is what a reader asks. A terminal attempt that still owes a
//! cleanup carries no `finalized_at` and therefore no pointer entry, so a
//! reader consulting finalized rows alone would report a superseded attempt
//! as current while newer work is still owed.
//!
//! Every index entry is written and removed in the same transaction as its
//! row, so one can never outlive the other. [`Table::upsert`],
//! [`Table::allocate_instance`], [`Table::allocate_instance_and_addrs`],
//! [`Table::delete`], [`Table::sweep_expired`] and [`Table::prune`] are
//! therefore this table's only writers, and that is enforced by the compiler
//! rather than by convention: the generic write API on [`Table`] is bounded by
//! [`UniqueKey`](crate::UniqueKey) and [`Value`](super::Value), and
//! [`OperationAttempt`] implements neither. `put`, `insert`,
//! `update_with_transaction` and `delete_with_transaction` therefore do not
//! exist for this table at all, so no caller can store a row the indexes never
//! learn about, or drop one and leave its entries behind. The record's key and
//! serialized value are reached through [`OperationAttempt::record_key`] and
//! [`OperationAttempt::record_value`], which are private to this module.
//!
//! The same boundary governs reading. [`Table::iter`] bounds its scan below
//! [`RESERVED`], so it yields records and nothing else, and the generic
//! [`Iterable`](crate::Iterable) API is not implemented for this record at
//! all. Its scans cover key ranges the caller does not choose — the whole
//! column family for `iter`, and for `prefix_iter` whatever the prefix spans,
//! which an empty or deliberately reserved prefix extends over the index
//! entries — and an index key is not a record and does not decode as one, so
//! such a scan would yield a decoding error rather than a row. That exclusion
//! is enforced as the write one is, by a bound this record does not satisfy
//! rather than by convention.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest;
use jiff::{SignedDuration, Timestamp};
use rocksdb::{Direction, IteratorMode, OptimisticTransactionDB, ReadOptions, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::core_component::is_core_component;
use super::key_segment::push_segment;
use super::{
    CoreComponent, InstanceAllocation, InstanceAllocationError, ListenerBinding, ListenerTransport,
    PortAllocation, PortAllocationError, PortOwner, SystemLogCollectorTable,
};
use crate::{
    EXCLUSIVE, Map, Table,
    timestamp::{
        I64_NANOS_JIFF_INVARIANT, from_i64_nanos, saturating_i64_nanos, ts_nanoseconds_saturating,
        ts_nanoseconds_saturating_option,
    },
    types::FromKeyValue,
};

const KEY_SEGMENT_CONTEXT: &str = "index key segment";

/// The first byte reserved for the index key spaces.
///
/// No valid UTF-8 string starts with a byte this large, so no record key can
/// reach this space and no index key can reach the record space.
const RESERVED: u8 = 0xf8;

/// The leading byte of the non-terminal `(host, target, instance)` index.
const NON_TERMINAL: u8 = 0xf8;

/// The leading byte of the owed-cleanup `(target, host, instance)` index.
const OWED_CLEANUP: u8 = 0xf9;

/// The leading byte of the `expires_at` index.
const EXPIRES_AT: u8 = 0xfa;

/// The width of an encoded timestamp: the seconds, then the nanoseconds.
const TIMESTAMP_LEN: usize = 12;

/// The width of a SHA-256 digest.
const DIGEST_LEN: usize = 32;

/// The length of a UUID in its canonical hyphenated form.
const UUID_LEN: usize = 36;

/// The domain and version separation the install-intent transcript opens
/// with.
const INSTALL_INTENT_DOMAIN: &[u8; 24] = b"clumit-install-intent-v1";

/// The transcript tag of a [`BuildSelector::Version`].
///
/// The selector tags are pinned here, beside the transcript they belong to,
/// rather than derived from the declaration order of [`BuildSelector`]: a
/// table beside the type would let two implementations number them
/// differently and disagree on every digest.
const SELECTOR_VERSION_TAG: u8 = 0;

/// The transcript tag of a [`BuildSelector::Commit`].
const SELECTOR_COMMIT_TAG: u8 = 1;

/// The transcript tag of [`OnFailure::Rollback`].
const ON_FAILURE_ROLLBACK_TAG: u8 = 0;

/// The transcript tag of [`OnFailure::Hold`].
const ON_FAILURE_HOLD_TAG: u8 = 1;

/// The bind-address count that encodes an absent list.
///
/// `None` and an empty list are different requests, so they cannot share the
/// count `0`. A list this long cannot be encoded, and is refused rather than
/// allowed to read back as `None`.
const ABSENT_BIND_ADDRS: u32 = u32::MAX;

/// The length word that encodes an absent configuration template.
///
/// An empty id is a distinct request, so absence cannot use length zero.
/// An id this long is refused rather than allowed to read back as `None`.
const ABSENT_CONFIG_TEMPLATE: u32 = u32::MAX;

/// The byte the install intent's transcript ends with when the operator asked
/// for the Sensor to run as root.
///
/// The transcript ends with nothing when the operator did not, so every digest
/// computed before the switch existed stays what it was.
const RUN_AS_ROOT_TAG: u8 = 0x01;

/// The operator's intent for an attempt.
///
/// This is recorded for display and audit; it is not a wire distinction,
/// because installing and updating a package are the same operation on the
/// wire. `Install` versus `Update` reflects only whether the target already
/// had a build.
///
/// Adding a variant later is cheap: the stored encoding is the variant index,
/// so appending one does not disturb existing rows.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Action {
    Install = 1,
    Update = 2,
    Remove = 3,
    /// A pending host onboarding: no package, and the host has not checked in
    /// yet.
    Onboard = 4,
    /// An apply of a managed config to an installed module instance, without
    /// a package.
    ///
    /// Its row names the host, target and instance as an update's does, and
    /// its package fields may be empty, as an onboarding's are.
    ApplyConfig = 5,
}

/// How far `REview` has driven an attempt.
///
/// Coarse by design. The manager sets it at the boundaries it controls; the
/// fine verify/enroll/start sub-steps are roxyd-internal and are not stored
/// here.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Phase {
    Pending = 1,
    Dispatched = 2,
    AwaitingReport = 3,
    Completed = 4,
}

/// The compensation an attempt still owes.
///
/// Held behind an `Option` on the record, so "nothing owed" is `None` rather
/// than a sentinel variant.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum CleanupState {
    /// A `Deregister` is owed against the registrar.
    PendingDeregister = 1,
    /// A minted identity that never checked in is owed a teardown.
    PendingIdentityTeardown = 2,
}

/// The terminal result of an apply.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Outcome {
    Succeeded = 1,
    Failed = 2,
    RolledBack = 3,
    Cancelled = 4,
}

/// The remedy group of an attempt that finalized [`Outcome::Failed`].
///
/// It records why the attempt failed as a closed set of remedies an operator
/// can act on, not as the cause itself. Which failure maps to which kind is
/// `review`'s decision, and this crate stores the value it is given, with one
/// exception it decides itself: [`Table::sweep_expired`], which finalizes an
/// expired attempt `Failed` inside this crate, writes
/// [`FailureKind::NoConfirmation`].
///
/// The stored encoding is the variant index, the 0-based declaration
/// position, as for [`Action`]; the discriminants below are not stored. A
/// kind is therefore only ever appended, never inserted or reordered, and
/// appending one leaves existing rows readable without a format change.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum FailureKind {
    /// The host lacked disk space.
    HostDiskSpace = 1,
    /// The host's agent cannot take this enrollment.
    HostAgentUnsupported = 2,
    /// The host's namespace is not configured.
    HostNotPrepared = 3,
    /// An instance not under management is in the way.
    UnmanagedInstance = 4,
    /// The requested build is reported failed on the host.
    ServiceFailed = 5,
    /// The host answered, but the requested build is not in place.
    NotApplied = 6,
    /// The registrar refused the registration.
    TrustAnchorRefused = 7,
    /// The selected build can no longer be served.
    BuildNotServable = 8,
    /// No confirmation arrived before the attempt's deadline.
    NoConfirmation = 9,
    /// Anything else.
    Other = 10,
    /// The host refused the apply because another process already listens on
    /// the configured listen port. Change the port and submit the operation
    /// again.
    PortInUse = 11,
    /// The host refused the apply because a service account the package needs
    /// exists with other attributes. Fix the account on the host and submit
    /// the operation again.
    ServiceAccountConflict = 12,
    /// The host refused the apply because the namespace data root has an
    /// unexpected owner or mode. Fix the directory on the host and submit the
    /// operation again.
    NamespaceRootUnexpected = 13,
    /// `REview` restarted before it ever sent the operation and no longer
    /// holds the secret files the operation carried, so it never reached the
    /// host. Submit the operation again with new secrets.
    ManagedSecretsLost = 14,
}

/// One secret file an operation's sends carry, recorded by name and byte size
/// alone.
///
/// The content is never stored: `REview` keeps it in memory, and this record
/// is what lets it tell after a restart which operations carried secrets it no
/// longer holds. This crate stores both fields verbatim without validation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManagedSecretRecord {
    /// The secret file's name, as the caller gave it.
    pub name: String,
    /// The secret file's size in bytes, as the caller gave it.
    pub size: u32,
}

/// The terminating retry budget of an apply.
///
/// This crate stores the budget; `review` advances and enforces it. Unlike the
/// enums above, the field set here is a persisted shape: changing it needs its
/// own migration, so it stays minimal.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub attempts_made: u32,
    pub backoff_seconds: u32,
}

/// The build an operator asked for, as submitted.
///
/// A selector names a version or a commit, never both, and it is the request
/// rather than its resolution: a selector that resolves to a different commit
/// a week later is still the same request, which is why the install-intent
/// transcript carries the selector and not the resolved build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BuildSelector {
    /// A version, which the resolver turns into a build.
    Version(String),
    /// An exact commit.
    Commit(String),
}

/// What an apply does with a host it could not finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnFailure {
    /// Put the build that was there back.
    Rollback,
    /// Leave the failure standing for an operator to look at.
    Hold,
}

/// The request an allocating install was submitted with.
///
/// An allocating install forms a fresh `(host, target, instance)` on every
/// attempt, so only the client-supplied request key can dedupe the operator's
/// intent across a retry — and the row cannot compare the request itself,
/// since it records the build the selector resolved to rather than the
/// selector. So it holds [`InstallIntent::digest`] of this, and the only
/// question ever asked of the digest is equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallIntent {
    /// The host the package is to be installed on.
    pub host: String,
    /// The host-agnostic package id.
    pub target: String,
    /// The build the operator asked for.
    pub selector: BuildSelector,
    /// What to do if the apply fails.
    pub on_failure: OnFailure,
    /// The addresses the instance is to bind, by listener key.
    ///
    /// `None` and an empty list are distinct requests and hash to distinct
    /// digests: the first leaves the addresses to the component, the second
    /// asks for none at all.
    pub bind_addrs: Option<Vec<(String, SocketAddr)>>,
    /// The deploy-core configuration template id the install was submitted
    /// with, or `None` for an install submitted without one.
    ///
    /// `None` and `Some("")` are distinct requests.
    pub config_template: Option<String>,
    /// Whether the operator asked for the Sensor to run as root.
    ///
    /// It is part of what the client submitted, so a resubmission under the
    /// same request key with a different switch is a different request.
    pub run_as_root: bool,
}

impl InstallIntent {
    /// Returns the SHA-256 digest of this request.
    ///
    /// # Errors
    ///
    /// Returns an error if a segment is longer than `u32::MAX` bytes, or if
    /// the request carries `u32::MAX` bind addresses or more, which is the
    /// count reserved for an absent list, or if the configuration template is
    /// `u32::MAX` bytes long or longer, the length reserved for absence.
    pub fn digest(&self) -> Result<[u8; DIGEST_LEN]> {
        let transcript = self.transcript()?;
        digest::digest(&digest::SHA256, &transcript)
            .as_ref()
            .try_into()
            .context("a SHA-256 digest is 32 bytes wide")
    }

    /// Returns the byte-exact transcript the digest is taken over.
    ///
    /// The encoding is fixed here rather than left to each caller. "Length
    /// prefixed" is not a specification, and a digest two `REview` builds
    /// computed differently would turn every retry that crossed an update
    /// into a reused-request-key refusal, so a golden vector holds this
    /// still: every length and count is a fixed-width big-endian `u32`, so no
    /// field boundary can shift, and nothing but the fields below enters it —
    /// not the instance number, which the call allocates, and no timestamp.
    fn transcript(&self) -> Result<Vec<u8>> {
        let mut transcript = INSTALL_INTENT_DOMAIN.to_vec();
        push_segment(&mut transcript, &self.host, KEY_SEGMENT_CONTEXT)?;
        push_segment(&mut transcript, &self.target, KEY_SEGMENT_CONTEXT)?;
        let (tag, value) = match &self.selector {
            BuildSelector::Version(version) => (SELECTOR_VERSION_TAG, version),
            BuildSelector::Commit(commit) => (SELECTOR_COMMIT_TAG, commit),
        };
        transcript.push(tag);
        push_segment(&mut transcript, value, KEY_SEGMENT_CONTEXT)?;
        transcript.push(match self.on_failure {
            OnFailure::Rollback => ON_FAILURE_ROLLBACK_TAG,
            OnFailure::Hold => ON_FAILURE_HOLD_TAG,
        });
        if let Some(bind_addrs) = &self.bind_addrs {
            let count = u32::try_from(bind_addrs.len())
                .ok()
                .filter(|count| *count != ABSENT_BIND_ADDRS);
            let count = count.context("too many bind addresses to encode")?;
            transcript.extend_from_slice(&count.to_be_bytes());
            // The caller's order is not the transcript's: two requests that name
            // the same listeners in a different order are the same request. The
            // address breaks a tie between two entries under one listener key,
            // which the key alone leaves to the caller's order and so to chance.
            let mut sorted: Vec<&(String, SocketAddr)> = bind_addrs.iter().collect();
            sorted.sort_unstable_by(|left, right| {
                left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))
            });
            for (listener_key, addr) in sorted {
                push_segment(&mut transcript, listener_key, KEY_SEGMENT_CONTEXT)?;
                // `SocketAddr`'s own `Display`, named rather than re-derived: an
                // IPv6 address in square brackets, lowercase and compressed as
                // RFC 5952 says.
                push_segment(&mut transcript, &addr.to_string(), KEY_SEGMENT_CONTEXT)?;
            }
        } else {
            transcript.extend_from_slice(&ABSENT_BIND_ADDRS.to_be_bytes());
        }
        if let Some(id) = &self.config_template {
            let length =
                u32::try_from(id.len()).context("configuration template is too long to encode")?;
            if length == ABSENT_CONFIG_TEMPLATE {
                bail!("configuration template is too long to encode");
            }
            push_segment(&mut transcript, id, KEY_SEGMENT_CONTEXT)?;
        } else {
            transcript.extend_from_slice(&ABSENT_CONFIG_TEMPLATE.to_be_bytes());
        }
        if self.run_as_root {
            transcript.push(RUN_AS_ROOT_TAG);
        }

        Ok(transcript)
    }
}

/// Why a request key could not be resolved to an attempt.
#[derive(Debug, Error)]
pub enum RequestKeyError {
    /// The request key is not a `UUIDv4` in its canonical hyphenated form.
    ///
    /// Canonical is lowercase, so an otherwise well-formed key spelled with
    /// uppercase hex digits lands here rather than becoming a second key for
    /// the same UUID.
    #[error(
        "the request key {request_key} is not a UUIDv4 in canonical hyphenated form, which is lowercase"
    )]
    MalformedRequestKey {
        /// The key as submitted.
        request_key: String,
    },
    /// The request key already names an attempt submitted with a different
    /// request.
    ///
    /// The refusal names the key rather than the difference, for the same
    /// reason the row stores a digest rather than the fields: the difference
    /// is not recoverable from what is held, and a client that reused a key
    /// has a bug rather than a question.
    #[error("the request key {request_key} was already used for a different request")]
    RequestKeyReused {
        /// The key as submitted.
        request_key: String,
    },
    /// The lookup itself failed.
    #[error("cannot resolve the request key")]
    Read(#[source] anyhow::Error),
}

impl RequestKeyError {
    /// Returns whether resubmitting the same request could still succeed.
    ///
    /// Only a failed read can: a malformed or reused key is a client bug, and
    /// sending it again produces the same refusal.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Read(_))
    }
}

/// Why an allocating install could not take what it asked for.
///
/// The instance number and the addresses are two allocators, and the refusal
/// names which of them refused rather than collapsing them: an exhausted
/// number is a host that has run out of room for the component, while a
/// contended address is one listener the operator has to renumber.
#[derive(Debug, Error)]
pub enum AddressAllocationError {
    /// Every number in `1..=999` is taken for the `(host, component)` pair.
    #[error("every instance number is taken for component {component} on host {host}")]
    InstanceNumbersExhausted {
        /// The component whose numbers ran out.
        component: String,
        /// The host they ran out on.
        host: String,
    },
    /// Another owner already holds `(host, transport, port)`.
    ///
    /// The refusal carries the winner's owner triple, so the loser of a
    /// commit race reports who took the address rather than only that it
    /// failed.
    #[error("{transport} port {port} on host {host} is already allocated to {owner}")]
    PortAllocationConflict {
        /// The host the contended address is bound on.
        host: String,
        /// The transport the contended address is bound on.
        transport: ListenerTransport,
        /// The contended port.
        port: u16,
        /// Who holds it.
        owner: PortOwner,
    },
    /// The database read or write failed, or a stored row was invalid.
    #[error(transparent)]
    Database(#[from] anyhow::Error),
}

impl crate::util::ContentionError for AddressAllocationError {
    fn is_contention(&self) -> bool {
        match self {
            Self::Database(error) => crate::util::is_contention(error),
            _ => false,
        }
    }
}

impl From<InstanceAllocationError> for AddressAllocationError {
    fn from(error: InstanceAllocationError) -> Self {
        match error {
            InstanceAllocationError::InstanceNumbersExhausted { component, host } => {
                Self::InstanceNumbersExhausted { component, host }
            }
            InstanceAllocationError::Database(error) => Self::Database(error),
        }
    }
}

impl From<PortAllocationError> for AddressAllocationError {
    fn from(error: PortAllocationError) -> Self {
        match error {
            PortAllocationError::PortAllocationConflict {
                host,
                transport,
                port,
                owner,
            } => Self::PortAllocationConflict {
                host,
                transport,
                port,
                owner,
            },
            PortAllocationError::Database(error) => Self::Database(error),
        }
    }
}

/// Checks that `request` is the request `attempt` records, and that
/// `bindings` are the addresses that request asks for.
///
/// The row stores a digest and not the request, so no reader downstream can
/// tell an attempt recorded for one request from an allocation made for
/// another: [`Table::resolve_request_key`] answers a retry by comparing
/// digests, and the retry then rebuilds the map it sent from the allocation
/// rows. Were the two allowed to disagree, that rebuild would return
/// addresses the operator never submitted, under a key that answered as the
/// same request. Nothing else sees both, so they are tied here — the digest
/// says the request presented is the one the row records, and the comparison
/// below says the addresses taken are the ones it names. The template column
/// must also agree with the request: it is used to rebuild a re-sent install,
/// and a digest alone cannot prove that the column holds what it hashed.
///
/// The attempt's `privilege_profile` is not compared: it depends on the build
/// the selector resolves to, not on the request alone. The request's
/// `run_as_root` needs no column of its own, because the digest already holds
/// it.
///
/// The transport is not part of the tie. `bind_addrs` carries
/// `(listener key, address)` and nothing else, because which transport a
/// listener binds on is the component's to say and not the operator's, so
/// only the pairs are compared and `bindings` alone supplies the transport
/// the row is keyed by.
///
/// An absent `bind_addrs` and an empty one both take no address, and neither
/// is refused for an empty `bindings`: what keeps them distinct requests is
/// the digest, which encodes them differently, and not this check.
fn check_request(
    attempt: &OperationAttempt,
    request: &InstallIntent,
    bindings: &[ListenerBinding],
) -> Result<()> {
    if request.host != attempt.host || request.target != attempt.target {
        bail!(
            "operation attempt {} is for component {} on host {}, and the request presented with it asks for component {} on host {}",
            attempt.idempotency_key,
            attempt.target,
            attempt.host,
            request.target,
            request.host
        );
    }
    if request.config_template != attempt.config_template {
        bail!(
            "operation attempt {} records a configuration template other than the one presented with it",
            attempt.idempotency_key
        );
    }
    if attempt.install_intent != Some(request.digest()?) {
        bail!(
            "operation attempt {} records the digest of a request other than the one presented with it",
            attempt.idempotency_key
        );
    }
    let mut asked: Vec<(&str, SocketAddr)> = request
        .bind_addrs
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|(listener_key, addr)| (listener_key.as_str(), *addr))
        .collect();
    let mut taken: Vec<(&str, SocketAddr)> = bindings
        .iter()
        .map(|binding| (binding.listener_key.as_str(), binding.addr))
        .collect();
    // The request's order is not the caller's, exactly as the digest
    // transcript's is not: two lists naming the same listeners in a different
    // order are the same list.
    asked.sort_unstable();
    taken.sort_unstable();
    if asked != taken {
        bail!(
            "the addresses presented for operation attempt {} are not the ones its request asks for",
            attempt.idempotency_key
        );
    }
    Ok(())
}

/// Returns whether `key` is a `UUIDv4` in its canonical hyphenated form.
///
/// Canonical means lowercase: RFC 9562 renders a UUID with `a`-`f` and
/// nothing else, and a key is compared here as the byte string it is keyed
/// by. Accepting uppercase would let one UUID arrive as two distinct request
/// keys, each finding no row under the other and each starting its own
/// install — the deduplication the key exists for, defeated by a spelling.
///
/// This is a shape check and nothing more. It does not stop a client sending
/// a constant or replaying a stored value: not re-using a key is a client
/// obligation, and the server cannot verify it.
pub(crate) fn is_uuid_v4(key: &str) -> bool {
    if key.len() != UUID_LEN {
        return false;
    }
    let bytes = key.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    // The version nibble is `4`, and the variant nibble is one of `8`, `9`,
    // `a` or `b`.
    bytes.get(14) == Some(&b'4') && matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
}

/// A package operation `REview` is executing on a host, a managed-config apply
/// to an installed instance, or a pending host onboarding.
///
/// # Not `apply_attempts`
///
/// `operation_attempt` is **not** aice-web-next's `apply_attempts` table, and
/// neither replaces the other. `apply_attempts` lives in aice-web-next's auth
/// database and tracks **one operator's config-Apply run through the UI** —
/// which drafts that click intended to dispatch, and whether the browser-side
/// run still holds its lock. `operation_attempt` tracks **the package
/// operation `REview` is executing on a host**, survives a `REview` restart,
/// and carries the compensation owed to bootroot. They sit on different sides of
/// the API, key on different things, and have different lifetimes: the UI
/// ledger cannot answer "is there an owed `Deregister`", and this one cannot
/// answer "did that click finish dispatching". Do not collapse them or drive
/// one from the other.
///
/// # Absent values
///
/// Every package-scoped field — `target`, `package_digest`,
/// `resolved_version`, `resolved_commit` — is a plain `String`, so a reader
/// never has to guess which absent encoding a given field uses. All four are
/// empty for [`Action::Onboard`]. An [`Action::ApplyConfig`] names its
/// `target` but carries no package, so its `package_digest`,
/// `resolved_version` and `resolved_commit` may be empty. `backup_id` and
/// `pre_update_version` are core-update-scoped rather than package-scoped, and
/// use `Option` as each other does. `config_template` is absent for an install
/// submitted without a template and for every other action.
/// `privilege_profile` is absent for an install or update that carries no
/// profile and for every other action. `managed_secrets` is empty and
/// `managed_config_digest` absent for an operation whose sends carry none,
/// which every [`Action::Remove`] and [`Action::Onboard`] is. `apply_result`
/// is absent for every action other than [`Action::ApplyConfig`], and for one
/// `REview` has not answered yet. `install_intent`,
/// `failure_kind` and `finalized_at` are neither: each is absent for a state
/// the row is genuinely in — an operation that dedupes on something other
/// than a request digest, an attempt that did not fail, and an attempt that
/// is not finished with — so each is an `Option` too.
///
/// # Identity
///
/// The row is keyed by `idempotency_key` alone: `REview` generates a distinct
/// key per logical operation, so a re-drive or a resume with the same key
/// finds or upserts the same row and never creates a duplicate. `host`,
/// `target` and `instance` are data on the row, not part of the key. The key
/// is never empty, and both the write and the decode path reject an empty one:
/// the shared table iterator reads an empty key as indexed-table metadata and
/// skips it, so such a row would be invisible to the very scans this ledger
/// exists to support.
///
/// # Writing
///
/// Every write to this table has to maintain the three secondary indexes, and
/// the latest pointer where it finalizes the row, in the same transaction as
/// the row, so the record is written only through the
/// index-aware `upsert`, `delete`, `sweep_expired` and `prune` on
/// `Table<'_, OperationAttempt>`. Nothing else can write it: the generic write
/// API on [`Table`] — `put`, `insert`,
/// `update_with_transaction`, `delete_with_transaction` — is bounded by
/// [`UniqueKey`](crate::UniqueKey) and the crate's `Value` trait, and this
/// record implements neither, so those methods do not exist for its table.
///
/// A record that does implement [`UniqueKey`](crate::UniqueKey) is admitted:
///
/// ```
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::TorExitNode>();
/// ```
///
/// An `OperationAttempt` is not, which is what stops a caller from storing a
/// live row that `live_attempt` and the sweep would never see:
///
/// ```compile_fail
/// fn generic_write_api<R: review_database::UniqueKey>() {}
/// generic_write_api::<review_database::OperationAttempt>();
/// ```
///
/// # Iterating
///
/// The record space and the index spaces share one column family, so a scan
/// whose range the caller does not choose can run off the records and into the
/// index entries, which are not records and do not decode as one. The generic
/// [`Iterable`](crate::Iterable) API on [`Table`] is therefore not implemented
/// for this record: `iter` there covers the whole column family, and
/// `prefix_iter` covers whatever the prefix spans, which for an empty or
/// deliberately reserved prefix is the index entries too. `Table::iter` on
/// this table is the supported record iterator, and it bounds its scan below
/// the reserved range.
///
/// A record whose column family holds records alone is admitted:
///
/// ```
/// use review_database::{Iterable, Table, TorExitNode};
///
/// fn generic_iteration(table: &Table<TorExitNode>) {
///     let _ = table.prefix_iter(todo!(), None, b"");
/// }
/// ```
///
/// An `OperationAttempt` is not, which is what stops a caller from reaching an
/// index entry through a scan that expects a row:
///
/// ```compile_fail,E0599
/// use review_database::{Iterable, OperationAttempt, Table};
///
/// fn generic_iteration(table: &Table<OperationAttempt>) {
///     let _ = table.prefix_iter(todo!(), None, b"");
/// }
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct OperationAttempt {
    /// The globally unique key of the logical operation. Never empty.
    pub idempotency_key: String,
    /// The host the operation applies to.
    pub host: String,
    /// The host-agnostic package id. Empty for [`Action::Onboard`].
    pub target: String,
    /// The instance number this operation concerns, or `None` for a component
    /// whose class has no instance dimension.
    ///
    /// This is the number, not a composed name, and it is the same type the
    /// wire carries, so nothing has to convert or compare string forms; the
    /// three-digit zero-padded rendering belongs to the certificate SAN and
    /// the registration id. For a module it is the number
    /// [`InstanceAllocation`] holds for the attempt — the smallest free one in
    /// `1..=999` for the `(host, target)` pair when
    /// [`Table::allocate_instance`] picked it. A core component's class has no
    /// instance dimension at all, so it is `None` and no number is taken.
    pub instance: Option<u32>,
    /// The operator's intent.
    pub action: Action,
    /// The digest of the request an allocating install was submitted with, or
    /// `None` for every other operation.
    ///
    /// It is what resolves a resubmitted request key: an equal digest returns
    /// this row, which is what makes a retry idempotent, and a different one
    /// is refused. Update, remove and onboard are keyed by a
    /// `REview`-generated value that is unique by construction, so they have
    /// nothing to compare and store none — and a stored `None` presented with
    /// a digest is a refusal like any other mismatch. The write path holds
    /// the two sides together: an [`Action::Install`] without a digest is
    /// refused, as is a digest under any other action. An attempt that carries
    /// one is keyed by the request key the client supplied, which is a `UUIDv4`
    /// in canonical hyphenated form. See [`InstallIntent::digest`] and
    /// [`Table::resolve_request_key`].
    pub install_intent: Option<[u8; DIGEST_LEN]>,
    /// The configuration template id an install was submitted with.
    ///
    /// It is `None` for an install without one and for every other action.
    /// This crate stores it verbatim without validation. It is persisted
    /// because a re-sent install is rebuilt from this row.
    pub config_template: Option<String>,
    /// The digest of the package being applied. Empty for [`Action::Onboard`],
    /// and may be empty for [`Action::ApplyConfig`].
    pub package_digest: String,
    /// The version the selector resolved to. Empty for [`Action::Onboard`],
    /// and may be empty for [`Action::ApplyConfig`].
    pub resolved_version: String,
    /// The commit the selector resolved to. Empty for [`Action::Onboard`],
    /// and may be empty for [`Action::ApplyConfig`].
    ///
    /// Recorded alongside `resolved_version`, never version alone: the same
    /// version may carry different commits.
    pub resolved_commit: String,
    /// How far `REview` has driven the attempt.
    pub phase: Phase,
    /// The compensation still owed, or `None` when nothing is owed.
    ///
    /// Tracked separately from `outcome`, because the obligation is durable
    /// and is not bounded by the apply's retry budget: an apply may terminate
    /// `Failed` with a teardown still owed, and that owed work is re-driven
    /// once the registrar becomes reachable.
    pub cleanup_state: Option<CleanupState>,
    pub started_at: Timestamp,
    /// The apply's terminating retry budget.
    pub retry_policy: RetryPolicy,
    /// The terminal result, or `None` while the attempt is non-terminal.
    pub outcome: Option<Outcome>,
    /// Why the attempt failed, as a remedy group, or `None` for an attempt
    /// that did not fail.
    ///
    /// It is `Some` **if and only if** `outcome` is
    /// `Some(`[`Outcome::Failed`]`)`, and every write to the table refuses a
    /// row that says otherwise — including a later re-write of a failed row,
    /// such as the discharge of its owed cleanup, which carries the kind
    /// forward. [`Table::sweep_expired`] writes
    /// [`FailureKind::NoConfirmation`]; every other kind is the caller's.
    pub failure_kind: Option<FailureKind>,
    /// When the attempt was finished with, or `None` while it still has work
    /// to do.
    ///
    /// It is `Some` **if and only if** `outcome` is terminal and
    /// `cleanup_state` is empty — the fully discharged state, not merely the
    /// terminal one — and [`Table::upsert`] refuses a row that says otherwise.
    /// An apply that terminated `Failed` with a teardown still owed is
    /// terminal and not finished, so it carries `None` and the retention
    /// sweep cannot reach it; the later transaction that discharges the last
    /// of its `cleanup_state` is what stamps this, together with the latest
    /// pointer.
    ///
    /// `started_at` and `expires_at` cannot stand in for it: the first is
    /// when the attempt began, and the second a deadline it may never reach.
    pub finalized_at: Option<Timestamp>,
    /// The durable absolute deadline, set for every action.
    ///
    /// For an [`Action::Onboard`] it is the join-token wrap TTL at mint, so
    /// the expiry clock survives a `REview` restart; the single-use token itself
    /// is never persisted. For the other actions it is a generous absolute
    /// deadline, large enough that a slow link carrying a core-component image
    /// is normal. It exists because the retry budget is advanced only on a
    /// host check-in, so a host that never returns would otherwise leave its
    /// attempt non-terminal forever.
    pub expires_at: Timestamp,
    /// The id returned by the pre-update `backup::create`, set only for a
    /// core-component update of `REview`.
    pub backup_id: Option<u32>,
    /// The database format version in effect before the swap, set only for a
    /// core-component update of `REview`.
    pub pre_update_version: Option<String>,
    /// The privilege profile name the attempt's sends carry, stored verbatim
    /// without validation.
    ///
    /// A recovery re-send carries the same profile as the send it repeats.
    /// [`Table::upsert`] refuses it under any action other than
    /// [`Action::Install`] and [`Action::Update`]; an update can carry one
    /// because a re-apply of the installed build with a new profile is recorded
    /// as an update attempt. `None` on the wire means keeping the profile last
    /// applied.
    pub privilege_profile: Option<String>,
    /// The secret files the operation's sends carry, by name and byte size,
    /// in request order, or empty when they carry none.
    ///
    /// The content is never stored here. Stored verbatim without validation;
    /// [`Table::upsert`] refuses a non-empty list under [`Action::Remove`]
    /// and [`Action::Onboard`].
    pub managed_secrets: Vec<ManagedSecretRecord>,
    /// The digest of the managed-config text the operation's sends carry, as
    /// the caller computed it, or `None` when they carry no text.
    ///
    /// Stored verbatim without validation; [`Table::upsert`] refuses it under
    /// [`Action::Remove`] and [`Action::Onboard`].
    pub managed_config_digest: Option<String>,
    /// For an [`Action::ApplyConfig`] attempt, the result `REview` answered
    /// for it, in `REview`'s spelling, so a repeated request can be answered
    /// the same; `None` until `REview` sets it.
    ///
    /// Stored verbatim without validation; [`Table::upsert`] refuses it under
    /// any other action.
    pub apply_result: Option<String>,
}

impl OperationAttempt {
    /// Returns whether the apply has reached a terminal result.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.outcome.is_some()
    }

    /// Returns whether the attempt is terminal and owes no compensation.
    ///
    /// A discharged attempt is finalized in place and retained: the terminal
    /// record is the only thing that can answer whether the last operation
    /// succeeded, failed, or rolled back.
    #[must_use]
    pub fn is_fully_discharged(&self) -> bool {
        self.is_terminal() && self.cleanup_state.is_none()
    }

    /// Returns the key the record is stored under.
    ///
    /// This is deliberately not a [`UniqueKey`](crate::UniqueKey)
    /// implementation: that trait, together with [`Value`](super::Value), is
    /// what admits a record to the generic write API on [`Table`], which
    /// writes the row alone. See the module documentation.
    fn record_key(&self) -> &[u8] {
        self.idempotency_key.as_bytes()
    }

    /// Returns the record's serialized value.
    ///
    /// Private for the same reason as [`OperationAttempt::record_key`].
    fn record_value(&self) -> Vec<u8> {
        let value = Value {
            host: Cow::Borrowed(&self.host),
            target: Cow::Borrowed(&self.target),
            instance: self.instance,
            action: self.action,
            install_intent: self.install_intent,
            package_digest: Cow::Borrowed(&self.package_digest),
            resolved_version: Cow::Borrowed(&self.resolved_version),
            resolved_commit: Cow::Borrowed(&self.resolved_commit),
            phase: self.phase,
            cleanup_state: self.cleanup_state,
            started_at: self.started_at,
            retry_policy: self.retry_policy,
            outcome: self.outcome,
            finalized_at: self.finalized_at,
            expires_at: self.expires_at,
            backup_id: self.backup_id,
            pre_update_version: self.pre_update_version.as_deref().map(Cow::Borrowed),
            failure_kind: self.failure_kind,
            config_template: self.config_template.as_deref().map(Cow::Borrowed),
            privilege_profile: self.privilege_profile.as_deref().map(Cow::Borrowed),
            managed_secrets: Cow::Borrowed(&self.managed_secrets),
            managed_config_digest: self.managed_config_digest.as_deref().map(Cow::Borrowed),
            apply_result: self.apply_result.as_deref().map(Cow::Borrowed),
        };
        super::serialize(&value).expect("serializable")
    }
}

impl FromKeyValue for OperationAttempt {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        if key.is_empty() {
            bail!("an operation attempt key must not be empty");
        }
        let idempotency_key = std::str::from_utf8(key)?.to_string();
        let value: Value = super::deserialize(value)?;

        Ok(Self {
            idempotency_key,
            host: value.host.into_owned(),
            target: value.target.into_owned(),
            instance: value.instance,
            action: value.action,
            install_intent: value.install_intent,
            config_template: value.config_template.map(Cow::into_owned),
            package_digest: value.package_digest.into_owned(),
            resolved_version: value.resolved_version.into_owned(),
            resolved_commit: value.resolved_commit.into_owned(),
            phase: value.phase,
            cleanup_state: value.cleanup_state,
            started_at: value.started_at,
            retry_policy: value.retry_policy,
            outcome: value.outcome,
            failure_kind: value.failure_kind,
            finalized_at: value.finalized_at,
            expires_at: value.expires_at,
            backup_id: value.backup_id,
            pre_update_version: value.pre_update_version.map(Cow::into_owned),
            privilege_profile: value.privilege_profile.map(Cow::into_owned),
            managed_secrets: value.managed_secrets.into_owned(),
            managed_config_digest: value.managed_config_digest.map(Cow::into_owned),
            apply_result: value.apply_result.map(Cow::into_owned),
        })
    }
}

/// The stored form of everything but the key.
///
/// The string fields are `Cow` so that a write borrows them from the record
/// and a read owns them, without a second struct whose field order could
/// silently drift from this one: bincode writes no field names, so two
/// structs whose fields differ in order but not in type would decode each
/// other's bytes into the wrong fields without complaint. A field present on
/// one side and missing on the other is rejected rather than dropped, because
/// the encoding is read with options that refuse both a short value and
/// trailing bytes.
///
/// A new field is appended, never inserted, so that an older layout stays a
/// strict prefix of this one; the format step that introduces it relies on
/// that to tell the two apart.
#[derive(Deserialize, Serialize)]
struct Value<'a> {
    host: Cow<'a, str>,
    target: Cow<'a, str>,
    instance: Option<u32>,
    action: Action,
    install_intent: Option<[u8; DIGEST_LEN]>,
    package_digest: Cow<'a, str>,
    resolved_version: Cow<'a, str>,
    resolved_commit: Cow<'a, str>,
    phase: Phase,
    cleanup_state: Option<CleanupState>,
    #[serde(with = "ts_nanoseconds_saturating")]
    started_at: Timestamp,
    retry_policy: RetryPolicy,
    outcome: Option<Outcome>,
    #[serde(with = "ts_nanoseconds_saturating_option")]
    finalized_at: Option<Timestamp>,
    #[serde(with = "ts_nanoseconds_saturating")]
    expires_at: Timestamp,
    backup_id: Option<u32>,
    pre_update_version: Option<Cow<'a, str>>,
    failure_kind: Option<FailureKind>,
    config_template: Option<Cow<'a, str>>,
    privilege_profile: Option<Cow<'a, str>>,
    managed_secrets: Cow<'a, [ManagedSecretRecord]>,
    managed_config_digest: Option<Cow<'a, str>>,
    apply_result: Option<Cow<'a, str>>,
}

/// Refuses a row carrying what its sends carry under an action that sends none
/// of it: a configuration template is an install's alone, a privilege profile
/// an install's or an update's, managed secrets and a managed-config digest
/// anything's but a removal's or an onboarding's, and an apply result an
/// apply-config's alone.
fn check_send_fields(attempt: &OperationAttempt) -> Result<()> {
    if attempt.config_template.is_some() && attempt.action != Action::Install {
        bail!(
            "operation attempt {} carries a configuration template under an action other than install",
            attempt.idempotency_key
        );
    }
    if attempt.privilege_profile.is_some()
        && !matches!(attempt.action, Action::Install | Action::Update)
    {
        bail!(
            "operation attempt {} carries a privilege profile under an action other than install or update",
            attempt.idempotency_key
        );
    }
    let sends_nothing = matches!(attempt.action, Action::Remove | Action::Onboard);
    if sends_nothing && !attempt.managed_secrets.is_empty() {
        bail!(
            "operation attempt {} carries managed secrets under a remove or onboard action",
            attempt.idempotency_key
        );
    }
    if sends_nothing && attempt.managed_config_digest.is_some() {
        bail!(
            "operation attempt {} carries a managed-config digest under a remove or onboard action",
            attempt.idempotency_key
        );
    }
    if attempt.apply_result.is_some() && attempt.action != Action::ApplyConfig {
        bail!(
            "operation attempt {} carries an apply result under an action other than apply-config",
            attempt.idempotency_key
        );
    }
    Ok(())
}

/// What a [`Table::prune`] call keeps.
///
/// Both bounds are required and they are OR'd: a prunable attempt is removed
/// once it exceeds either one, whichever fires first. A caller that does not
/// want one axis to bite passes a value loose enough that it never fires,
/// which keeps every call total.
///
/// Neither bound reaches the attempts the prune keeps unconditionally — the
/// attempt the latest pointer names for each `(host, target, instance)`
/// triple, and every attempt that is still non-terminal or still owes a
/// cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionBound {
    /// The greatest age a prunable attempt may reach, measured from its
    /// `finalized_at` against the instant handed to [`Table::prune`]. The
    /// design this table implements puts it at 30 days.
    ///
    /// An attempt exactly this old is kept: the bound removes one only once
    /// its age is greater. The measurement is from `finalized_at`, which is
    /// when the attempt was finished with, and never from `started_at`, which
    /// is when it began, or from `expires_at`, which is a per-action deadline
    /// and would order attempts by the policy that set it rather than by when
    /// the work happened.
    pub max_age: SignedDuration,
    /// How many terminal attempts one `(host, target, instance)` triple keeps,
    /// counting down from the one the latest pointer names.
    ///
    /// A triple holding exactly this many terminal attempts loses none of
    /// them: the bound removes only the ones past the count. Every terminal
    /// attempt of the triple is counted, including one that owes a cleanup and
    /// is therefore kept anyway.
    pub max_terminal_per_triple: usize,
}

/// Appends an instance number, `None` included, in a fixed five bytes.
fn push_instance(key: &mut Vec<u8>, instance: Option<u32>) {
    key.push(u8::from(instance.is_some()));
    key.extend_from_slice(&instance.unwrap_or_default().to_be_bytes());
}

/// Returns `at` as a stored row reads it back: saturated to the `i64`
/// nanosecond range.
fn stored_timestamp(at: Timestamp) -> Timestamp {
    from_i64_nanos(saturating_i64_nanos(at)).expect(I64_NANOS_JIFF_INVARIANT)
}

/// Returns `attempt` with its timestamps as a stored row reads them back, so
/// the attempt a write returns is the one a later read of it returns.
fn as_stored(mut attempt: OperationAttempt) -> OperationAttempt {
    attempt.started_at = stored_timestamp(attempt.started_at);
    attempt.finalized_at = attempt.finalized_at.map(stored_timestamp);
    attempt.expires_at = stored_timestamp(attempt.expires_at);
    attempt
}

/// Encodes a timestamp so that byte order is time order.
///
/// The timestamp is taken as the record stores it, saturated to the `i64`
/// nanosecond range, so the key a deletion recomputes from a stored record is
/// the key its insertion wrote.
fn timestamp_bytes(at: Timestamp) -> Vec<u8> {
    const NANOS_PER_SECOND: i64 = 1_000_000_000;

    let nanos = saturating_i64_nanos(at);
    let mut seconds = nanos.div_euclid(NANOS_PER_SECOND).to_be_bytes();
    if let Some(first) = seconds.first_mut() {
        // Flip the sign bit, so that an instant before the epoch sorts before
        // one after it instead of after every one of them.
        *first ^= 0x80;
    }
    let mut key = Vec::with_capacity(TIMESTAMP_LEN);
    key.extend_from_slice(&seconds);
    let subsec = u32::try_from(nanos.rem_euclid(NANOS_PER_SECOND))
        .expect("a Euclidean remainder by one second is in 0..1_000_000_000");
    key.extend_from_slice(&subsec.to_be_bytes());
    key
}

/// The single-flight key of a `(host, target, instance)` triple.
///
/// The instance is part of the key because a host may run several instances of
/// one module: keying on `(host, target)` alone would block adding a second
/// instance while the first one's install is still running.
fn non_terminal_key(host: &str, target: &str, instance: Option<u32>) -> Result<Vec<u8>> {
    let mut key = vec![NON_TERMINAL];
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    push_segment(&mut key, target, KEY_SEGMENT_CONTEXT)?;
    push_instance(&mut key, instance);
    Ok(key)
}

/// The owed-cleanup key of a `(target, host, instance)` triple.
///
/// The triple alone: the key carries no idempotency key to tell two attempts
/// of one triple apart, so a second attempt owing a cleanup for it overwrites
/// the entry rather than queueing beside it. That is the storage half of the
/// invariant that at most one attempt owes a cleanup per triple, which is
/// what lets [`Table::latest_attempt`] have a single row to return. That a
/// second one never arises is not this crate's to enforce: the guard that
/// refuses the update, remove or re-onboard which would create one lives in
/// the repository driving that path.
fn owed_cleanup_key(target: &str, host: &str, instance: Option<u32>) -> Result<Vec<u8>> {
    let mut key = vec![OWED_CLEANUP];
    push_segment(&mut key, target, KEY_SEGMENT_CONTEXT)?;
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    push_instance(&mut key, instance);
    Ok(key)
}

/// The latest-pointer key of a `(host, target, instance)` triple.
///
/// It carries no lead byte, because it lives in a column family of its own:
/// there is no record space beside it to stay clear of.
fn latest_pointer_key(host: &str, target: &str, instance: Option<u32>) -> Result<Vec<u8>> {
    let mut key = Vec::new();
    push_segment(&mut key, host, KEY_SEGMENT_CONTEXT)?;
    push_segment(&mut key, target, KEY_SEGMENT_CONTEXT)?;
    push_instance(&mut key, instance);
    Ok(key)
}

/// The `expires_at` key of one attempt.
fn expires_at_key(attempt: &OperationAttempt) -> Result<Vec<u8>> {
    let mut key = vec![EXPIRES_AT];
    key.extend_from_slice(&timestamp_bytes(attempt.expires_at));
    push_segment(&mut key, &attempt.idempotency_key, KEY_SEGMENT_CONTEXT)?;
    Ok(key)
}

/// The index entries an attempt owns in the state it is in.
///
/// Every attempt is in the `expires_at` index, whatever its action: the
/// deadline is not an [`Action::Onboard`] affair, and the sweep scans them
/// all.
fn index_keys(attempt: &OperationAttempt) -> Result<Vec<Vec<u8>>> {
    let mut keys = vec![expires_at_key(attempt)?];
    if !attempt.is_terminal() {
        keys.push(non_terminal_key(
            &attempt.host,
            &attempt.target,
            attempt.instance,
        )?);
    }
    if attempt.cleanup_state.is_some() {
        keys.push(owed_cleanup_key(
            &attempt.target,
            &attempt.host,
            attempt.instance,
        )?);
    }
    Ok(keys)
}

/// Functions for the `operation_attempt` table.
impl<'d> Table<'d, OperationAttempt> {
    /// Opens the `operation_attempt` table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::OPERATION_ATTEMPTS).map(Table::new)
    }

    /// Returns an iterator over the stored attempts, whose keys are the
    /// idempotency keys in lexicographic order.
    ///
    /// This is the table's only iterator. The generic
    /// [`Iterable`](crate::Iterable) API on [`Table`] is not implemented for
    /// this record, because its scans cover key ranges the caller does not
    /// choose and would therefore also yield the index key spaces, which are
    /// not records and do not decode as one. This one stops below the first
    /// byte the index key spaces reserve, so it yields records and nothing
    /// else.
    #[must_use]
    pub fn iter(
        &self,
        direction: Direction,
        from: Option<&[u8]>,
    ) -> super::TableIter<'_, OperationAttempt> {
        let mut readopts = ReadOptions::default();
        readopts.set_iterate_upper_bound([RESERVED]);
        let mode = match from {
            Some(from) => IteratorMode::From(from, direction),
            None => match direction {
                Direction::Forward => IteratorMode::Start,
                Direction::Reverse => IteratorMode::End,
            },
        };
        super::TableIter::new(self.map.db.iterator_cf_opt(self.map.cf, readopts, mode))
    }

    /// Returns the attempt with the given idempotency key, or `None` if no
    /// such attempt exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database
    /// operation fails.
    pub fn get(&self, idempotency_key: &str) -> Result<Option<OperationAttempt>> {
        let key = idempotency_key.as_bytes();
        let Some(value) = self.map.get(key)? else {
            return Ok(None);
        };
        Ok(Some(OperationAttempt::from_key_value(key, value.as_ref())?))
    }

    /// Returns the live attempt for `(host, target, instance)`, or `None` if
    /// the triple has none.
    ///
    /// This is the single-flight guard's read side, and it survives a `REview`
    /// restart because the answer is in the database rather than in process
    /// memory.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database
    /// operation fails.
    pub fn live_attempt(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<Option<OperationAttempt>> {
        let key = non_terminal_key(host, target, instance)?;
        let Some(idempotency_key) = self.map.get(&key)? else {
            return Ok(None);
        };
        let idempotency_key = std::str::from_utf8(idempotency_key.as_ref())
            .context("the non-terminal index holds an invalid idempotency key")?;
        self.get(idempotency_key)
    }

    /// Returns the attempt that owes a cleanup for `(target, host, instance)`,
    /// or `None` if the triple owes none.
    ///
    /// At most one attempt can: the owed-cleanup key is the triple alone, so
    /// a second write for it overwrites the first rather than queueing beside
    /// it. A terminal attempt is included, because the obligation outlives
    /// the outcome, and this is what "a re-onboard is blocked while a
    /// teardown is owed" reads.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database
    /// operation fails.
    pub fn attempt_owing_cleanup(
        &self,
        target: &str,
        host: &str,
        instance: Option<u32>,
    ) -> Result<Option<OperationAttempt>> {
        let key = owed_cleanup_key(target, host, instance)?;
        let Some(idempotency_key) = self.map.get(&key)? else {
            return Ok(None);
        };
        let idempotency_key = std::str::from_utf8(idempotency_key.as_ref())
            .context("the owed-cleanup index holds an invalid idempotency key")?;
        self.get(idempotency_key)
    }

    /// Returns the current attempt for `(host, target, instance)`, or `None`
    /// if the triple has none.
    ///
    /// This is one ordered lookup rather than three, and the order is the
    /// rule:
    ///
    /// 1. a non-terminal row for the triple, if there is one. At most one
    ///    can be, since the non-terminal index admits a single live attempt
    ///    per triple — and an allocating install forms a fresh triple, so it
    ///    never contends for the slot;
    /// 2. otherwise the row that still owes a cleanup, if there is one. It
    ///    carries no `finalized_at` and so no pointer entry, and consulting
    ///    the pointer first would report a superseded attempt as current
    ///    while newer work is still owed;
    /// 3. otherwise the row the latest pointer names.
    ///
    /// What the three can overlap on is one row, not two: a single in-flight
    /// attempt that is non-terminal and already carries the `cleanup_state`
    /// armed before its mint appears under both indexes, and both steps name
    /// it.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored value is invalid, if the latest-pointer
    /// column family is not registered, or if the database operation fails.
    pub fn latest_attempt(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<Option<OperationAttempt>> {
        if let Some(live) = self.live_attempt(host, target, instance)? {
            return Ok(Some(live));
        }
        if let Some(owing) = self.attempt_owing_cleanup(target, host, instance)? {
            return Ok(Some(owing));
        }
        self.pointed_at_attempt(host, target, instance)
    }

    /// Returns the attempt a resubmitted request key names, or `None` if no
    /// attempt is held under it.
    ///
    /// A key whose stored digest equals `install_intent` returns that row,
    /// which is what makes a retry idempotent. A key whose stored digest
    /// differs — a stored `None` included, since an operation that dedupes on
    /// something else stores none — is refused with
    /// [`RequestKeyError::RequestKeyReused`], because overwriting the first
    /// row would destroy a live attempt's record along with the allocations
    /// that hang off it.
    ///
    /// A `None` here is not a reservation, and it is not the decision to
    /// create. Two requests sharing one key can both be told it is free, so
    /// the install itself is written with [`Table::create_or_resolve`], which
    /// makes that decision again under the key's own lock and in the
    /// transaction that writes: the request that gets there second is
    /// answered with the attempt the first created, or refused where the
    /// request differs, rather than writing over it.
    ///
    /// The guarantee is bounded by retention: a client that replays a request
    /// after the row is gone gets a new install, and there is no tombstone.
    ///
    /// # Errors
    ///
    /// Returns [`RequestKeyError::MalformedRequestKey`] if `request_key` is
    /// not a `UUIDv4` in canonical hyphenated form,
    /// [`RequestKeyError::RequestKeyReused`] if it names an attempt submitted
    /// with a different request, and [`RequestKeyError::Read`] if the lookup
    /// itself fails. Only the last is retryable.
    pub fn resolve_request_key(
        &self,
        request_key: &str,
        install_intent: &[u8; DIGEST_LEN],
    ) -> Result<Option<OperationAttempt>, RequestKeyError> {
        if !is_uuid_v4(request_key) {
            return Err(RequestKeyError::MalformedRequestKey {
                request_key: request_key.to_string(),
            });
        }
        let Some(attempt) = self.get(request_key).map_err(RequestKeyError::Read)? else {
            return Ok(None);
        };
        let reused = || RequestKeyError::RequestKeyReused {
            request_key: request_key.to_string(),
        };
        let Some(stored) = attempt.install_intent else {
            return Err(reused());
        };
        // A plain comparison: this digest is not a secret. It is taken over a
        // request the client composed and still holds, so what its timing
        // could leak is what the client sent in the same call.
        if stored != *install_intent {
            return Err(reused());
        }
        Ok(Some(attempt))
    }

    /// Returns every attempt whose deadline had passed at `instant`, the
    /// earliest deadline first.
    ///
    /// The comparison is inclusive: an attempt whose `expires_at` is exactly
    /// `instant` has expired. Terminal attempts are included, because the
    /// index covers every row; [`Table::sweep_expired`] is what acts only on
    /// the non-terminal ones.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored value is invalid or the database operation
    /// fails.
    pub fn expired_attempts(&self, instant: Timestamp) -> Result<Vec<OperationAttempt>> {
        // Every stored deadline is at or after the start of the `i64`
        // nanosecond range, so none has passed at an instant before it. The
        // cutoff would otherwise saturate to that start and match the
        // deadlines stored there.
        if instant < stored_timestamp(instant) {
            return Ok(Vec::new());
        }
        let cutoff = timestamp_bytes(instant);
        self.attempts_in_index(&[EXPIRES_AT], Some(&cutoff))
    }

    /// Creates the attempt under the request key it carries, or returns the
    /// attempt already held under that key where the request is the same.
    ///
    /// This is how an install comes into existence. The three answers the
    /// request key allows — create it, return the attempt already running
    /// under it, refuse it as a reuse — are decided under that key's own lock
    /// and in the transaction that writes, so the decision cannot be
    /// overtaken between being made and being acted on. Two requests carrying
    /// one key are both told it is free by
    /// [`Table::resolve_request_key`], which answers outside any transaction;
    /// here the one that reads second, or whose commit conflicts and re-runs,
    /// finds the row the first wrote and is answered with it.
    ///
    /// The attempt returned is the one the store holds: this call's own row
    /// where it created it, and the first request's row where it did not. A
    /// caller told it did not create the row allocated an instance nothing
    /// now refers to, and releases it. Its timestamps are the stored ones,
    /// saturated to the `i64` nanosecond range, whichever row it is.
    ///
    /// [`Table::upsert`] carries an attempt already held under its key
    /// forward. It does not create one carrying an `install_intent`, so this
    /// decision has no way around it.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt carries no `install_intent`, since
    /// every other action is keyed by a value unique by construction and is
    /// written with [`Table::upsert`], if `finalized_at` is set for an attempt
    /// that is not fully discharged or unset for one that is, if
    /// `failure_kind` is set for an attempt whose outcome is not `Failed` or
    /// unset for one whose outcome is, or if the database operation fails.
    ///
    /// A refusal that concerns the request key carries a [`RequestKeyError`]
    /// a caller can downcast to: [`RequestKeyError::MalformedRequestKey`]
    /// where the key is not a `UUIDv4` in canonical hyphenated form, and
    /// [`RequestKeyError::RequestKeyReused`] where the key already names an
    /// attempt submitted with a different request.
    pub fn create_or_resolve(&self, attempt: &OperationAttempt) -> Result<OperationAttempt> {
        let Some(install_intent) = attempt.install_intent else {
            bail!(
                "only an attempt carrying an install intent is created under a request key; every other action is written with `upsert`"
            );
        };
        if !is_uuid_v4(&attempt.idempotency_key) {
            return Err(RequestKeyError::MalformedRequestKey {
                request_key: attempt.idempotency_key.clone(),
            }
            .into());
        }
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            if let Some(stored) = self.get_for_update(&attempt.idempotency_key, &txn)? {
                // The key is taken, and nothing is written either way. An
                // equal digest is this request resubmitted, and is answered
                // with the attempt already held under it — the row keeps its
                // record and the allocations that hang off it, and the
                // instance this caller allocated is the one released.
                // Anything else is a key used for a second request.
                if stored.install_intent == Some(install_intent) {
                    return Ok(stored);
                }
                return Err(RequestKeyError::RequestKeyReused {
                    request_key: attempt.idempotency_key.clone(),
                }
                .into());
            }
            self.write_with_transaction(None, attempt, &txn)?;
            txn.commit()
                .context("failed to store the operation attempt")?;
            Ok(as_stored(attempt.clone()))
        })
    }

    /// Stores an attempt already held under its idempotency key, replacing it
    /// and bringing every index in line with the new row.
    ///
    /// A re-drive or a resume therefore finalizes the existing row in place
    /// instead of adding a second row for the same logical operation. The row
    /// and its index entries are written in one transaction, so a row leaves
    /// the non-terminal index in the same write that makes it terminal, and
    /// leaves the owed-cleanup index in the same write that clears its
    /// `cleanup_state`.
    ///
    /// A write that leaves the attempt terminal and owing nothing carries
    /// `finalized_at`, and the write that first stamps it moves the latest
    /// pointer for its triple in the same transaction, so the two can never
    /// disagree. A later re-write of a row finalized earlier leaves the
    /// pointer alone, so an idempotent replay cannot name a superseded
    /// attempt current again. A write that moves the attempt to another
    /// triple takes the pointer with it, dropping the entry it left behind in
    /// that same transaction where it still names this attempt, so no triple
    /// is left pointing at a row that has since moved off it.
    ///
    /// An attempt carrying an `install_intent` is not created here: a write
    /// that finds no row under its key is refused, because deciding whether a
    /// request key is free is [`Table::create_or_resolve`]'s to make under
    /// that key's lock. Two requests sharing one key can both find it free in
    /// [`Table::resolve_request_key`], and a create through this path would
    /// let the second write over the attempt the first created. The row being
    /// replaced is read under an exclusive lock and its `install_intent` must
    /// match the one being written, so a write carrying a different request
    /// is refused here too.
    ///
    /// The same transaction releases the instance number the attempt holds,
    /// when the state it records is one that releases it. That is not
    /// something the caller opts into: an attempt that is terminal and owes no
    /// cleanup has nothing left that would revisit it, so a release left to a
    /// second write is a permanent leak if it never happens.
    ///
    /// The one field group a re-drive may not restate is the
    /// `(host, target, instance)` triple, and only while the key still holds
    /// an instance number for it. That number is released through the attempt
    /// that names it, so a row that moved off the triple would leave it held
    /// by a record that no longer mentions it and can no longer give it back.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt's idempotency key is empty, if
    /// `finalized_at` is set for an attempt that is not fully discharged or
    /// unset for one that is, if `failure_kind` is set for an attempt whose
    /// outcome is not `Failed` or unset for one whose outcome is, if an
    /// install carries no `install_intent` or an `install_intent` is carried
    /// by an attempt that is not an install, if a `config_template` is carried
    /// by an attempt that is not an install, if a `privilege_profile` is
    /// carried by an attempt that is neither an install nor an update, if
    /// `managed_secrets` is non-empty or `managed_config_digest` is set for a
    /// removal or an onboarding, if an `apply_result` is carried by an attempt
    /// that is not an apply-config, if
    /// the attempt carries an `install_intent` and no row is held under its
    /// key, which is [`Table::create_or_resolve`]'s decision to make, if
    /// the attempt is non-terminal and a different
    /// attempt is already live for its `(host, target, instance)` triple, if
    /// it moves the row off a `(host, target, instance)` triple whose
    /// instance number the key still holds, if the write moves the latest
    /// pointer and that column family is not registered, or if the database
    /// operation fails.
    ///
    /// A refusal that concerns the request key carries a [`RequestKeyError`] a
    /// caller can downcast to: [`RequestKeyError::MalformedRequestKey`] where
    /// an `install_intent` is keyed by something other than a `UUIDv4` in
    /// canonical hyphenated form, and [`RequestKeyError::RequestKeyReused`]
    /// where the row already held under the key was submitted with a different
    /// request.
    ///
    /// An empty key is rejected rather than stored because the shared table
    /// iterator skips one as indexed-table metadata, which would leave an
    /// in-flight or cleanup-owing attempt out of every scan.
    pub fn upsert(&self, attempt: &OperationAttempt) -> Result<()> {
        if attempt.idempotency_key.is_empty() {
            bail!("an operation attempt key must not be empty");
        }
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            // Read under the key's lock, so this is the same reading the
            // write below is composed against: an install the store holds no
            // row for is a create, and a create is decided in
            // `create_or_resolve` rather than here, where two requests
            // carrying one key would each write their own allocation. The
            // check lives here rather than in `upsert_with_transaction`,
            // which `allocate_instance` uses to create exactly such a row
            // once it has decided the key is free.
            if attempt.install_intent.is_some()
                && self
                    .get_for_update(&attempt.idempotency_key, &txn)?
                    .is_none()
            {
                bail!(
                    "an install attempt is created with `create_or_resolve`, which decides under the request key's lock whether it is free; `upsert` carries forward an attempt already held under its key"
                );
            }
            self.upsert_with_transaction(attempt, &txn)?;
            txn.commit()
                .context("failed to store the operation attempt")?;
            Ok(())
        })
    }

    /// Takes an instance number for the attempt's `(host, target)` pair and
    /// stores the attempt carrying it, and returns the stored attempt.
    ///
    /// This is how an attempt that installs a new instance of a module is
    /// first recorded. The number is the smallest free one in `1..=999` for
    /// the pair, and `attempt.instance` is whatever the allocator picked, not
    /// whatever was passed in, so passing a number in is neither required nor
    /// harmful.
    ///
    /// The returned attempt is whatever the key names once the call is done:
    /// the row just written, or — when the key already named one — that row
    /// exactly as it stands, which the call did not touch.
    ///
    /// The allocation and the attempt row are one transaction, which is not a
    /// convenience: a number taken by a transaction of its own is held by
    /// nothing if the process stops before the attempt is recorded, and
    /// nothing would ever give it back, because every release is justified by
    /// a record that in that case was never written. Either both land or
    /// neither does, and there is no entry point that takes a number without
    /// the attempt that owns it. An install that also names the addresses its
    /// instance is to bind takes them in that same transaction, through
    /// [`Table::allocate_instance_and_addrs`].
    ///
    /// Storing the attempt releases what it gives back, exactly as
    /// [`Table::upsert`] does, so a terminal attempt that gives its number
    /// back gives back the one it has just been handed. Only the write that
    /// starts an operation belongs here.
    ///
    /// # What may take a number
    ///
    /// Every condition below governs a *fresh* allocation, and is read only
    /// after the key lookup has found nothing. A key that already names an
    /// attempt takes no number, so none of them can refuse it: the row is
    /// returned whatever the payload presented alongside the key now says.
    ///
    /// Only an [`Action::Install`] naming a component. An update, a removal
    /// and an [`Action::ApplyConfig`] concern an instance that already has its
    /// number, and taking a second one for any of them would hand out a number
    /// nothing releases; an [`Action::Onboard`] carries no package at all, and
    /// its empty `target` would key a row on an unnamed component. All four
    /// are refused here rather than left to a caller to avoid, and so is an
    /// install whose `target` is empty.
    ///
    /// And only an attempt presented with the request it records. `request`
    /// is the install request the attempt was submitted with, and its host,
    /// target and digest must be the attempt's own: the row keeps a digest
    /// rather than the request itself, so an attempt recorded for one request
    /// and an allocation made for another are indistinguishable to every
    /// reader afterwards. An install that names addresses takes them through
    /// [`Table::allocate_instance_and_addrs`], so a `request` naming any is
    /// refused here.
    ///
    /// A core component has no instance dimension at all and takes no number:
    /// its attempts are recorded with [`Table::upsert`] and `instance = None`,
    /// and a second install of one is refused by the single row per
    /// `(component, host)` in [`CoreComponent`](super::CoreComponent). Two
    /// checks refuse one a number here, and the first does not need a row to
    /// exist: a `target` naming a canonical core-component package-id —
    /// `review`, `aice-web-next`, `roxyd` or `bootroot` — is refused outright,
    /// on a fresh store as much as a populated one, which is when the first
    /// install of one arrives. The registry read then catches a pair this
    /// build was told about under some other package-id.
    ///
    /// Classifying the four ids is not a fork of the packaging layer's
    /// registry into this crate's schema: no row stores it, nothing migrates
    /// when it changes, and `component` stays a `String` for the reasons under
    /// *Why `component` is a `String`* on
    /// [`CoreComponent`](super::CoreComponent). What is left to the caller is
    /// only a package-id neither check knows, which is not a core component
    /// this platform ships.
    ///
    /// Every pass reads the idempotency key **first**, the first pass as much
    /// as a re-run after a commit conflict, and a row under that key is the
    /// answer: it is returned as it stands and nothing is allocated. One key
    /// is one operator action, whether the second request for it arrives while
    /// the first is still committing or long after it finished, and selecting
    /// a number without that check is exactly how one action becomes two
    /// instances — and, for an action that already ended, how the record of
    /// how it ended is overwritten by a fresh attempt. Only when no such row
    /// exists is a number selected, and only then is anything about the
    /// presented attempt examined at all: an operator re-driving a recorded
    /// key gets the recorded answer, not a refusal earned by a payload the
    /// call was never going to act on.
    ///
    /// That read is the transaction's first, and it is a `get_for_update`, so
    /// there is no instant between deciding the key is free and writing it in
    /// which another drive can commit the row unseen. A competing commit
    /// either precedes the locked read, and is returned untouched, or follows
    /// it, and fails this commit — whereupon the re-run reads it and returns
    /// it. Reading the key before opening the transaction would leave exactly
    /// that gap: a row committed inside it is read by the write path as the
    /// row being replaced, with no conflict to stop the overwrite, because the
    /// transaction began after the commit it would have had to conflict with.
    ///
    /// # Errors
    ///
    /// None of these are reached when the idempotency key already names an
    /// attempt; that row is returned instead.
    ///
    /// Returns [`InstanceAllocationError::InstanceNumbersExhausted`] if every
    /// number in `1..=999` is taken for the pair, or
    /// [`InstanceAllocationError::Database`] if the attempt's action is not
    /// [`Action::Install`], if its `target` is empty, if that `target` names a
    /// core component or is registered as one on its `host`, if the database has no
    /// `instance_allocation` column family, if the attempt's idempotency key
    /// is empty, if `finalized_at` is set for an attempt that is not fully
    /// discharged or unset for one that is, if `failure_kind` is set for an
    /// attempt whose outcome is not `Failed` or unset for one whose outcome
    /// is, if the attempt is non-terminal and a different attempt is
    /// already live for its `(host, target, instance)` triple, if `request`
    /// is not the request the attempt records — a differing host, target,
    /// configuration template or digest — or if it asks for addresses, which is
    /// [`Table::allocate_instance_and_addrs`]'s call and not this one, or if
    /// the database operation fails.
    pub fn allocate_instance(
        &self,
        attempt: &OperationAttempt,
        request: &InstallIntent,
    ) -> Result<OperationAttempt, InstanceAllocationError> {
        self.allocate_instance_and_addrs(attempt, request, &[])
            .map_err(|error| match error {
                AddressAllocationError::InstanceNumbersExhausted { component, host } => {
                    InstanceAllocationError::InstanceNumbersExhausted { component, host }
                }
                AddressAllocationError::Database(error) => InstanceAllocationError::Database(error),
                // An install naming no address never reaches the port table,
                // so this arm cannot be taken. It is carried over rather than
                // panicking on a state the empty slice above rules out.
                error @ AddressAllocationError::PortAllocationConflict { .. } => {
                    InstanceAllocationError::Database(anyhow::Error::new(error))
                }
            })
    }

    /// Takes an instance number and every address in `bindings` for the
    /// attempt, and stores the attempt carrying the number, in one
    /// transaction; returns the stored attempt.
    ///
    /// This is [`Table::allocate_instance`] for an install that names the
    /// addresses its instance is to bind. The two differ in nothing else: an
    /// empty `bindings` is exactly the install that leaves the addresses to
    /// the component, and takes none.
    ///
    /// `bindings` is what `request` asks for, and is checked against it
    /// before anything is taken. The two are separate arguments because they
    /// do not carry the same thing: `bind_addrs` is the operator's, one
    /// address per listener key, while the transport each listener binds on
    /// is the component's and reaches this call only through `bindings` —
    /// which is why only the `(listener key, address)` pairs are compared. A
    /// `bindings` that is not the request's addresses is refused rather than
    /// written, because the row keeps the request's digest and template but
    /// not its addresses: a retry resolves its key by that digest and then
    /// rebuilds the map it sent from these rows, and rows taken for some
    /// other map would answer it with addresses nobody submitted.
    ///
    /// The instance number is taken **first**, because the address rows'
    /// owner names it and it has to be chosen before they can be keyed. All
    /// of it is one transaction — the number, the address rows with both
    /// their index entries, and the `operation_attempt` row — which is not a
    /// convenience: a resource taken by a transaction of its own is held by
    /// nothing if the process stops before the attempt is recorded, and
    /// nothing would ever give it back, because every release is justified by
    /// a record that in that case was never written. A crash between an
    /// instance row and its address rows would likewise leave a held number
    /// owning no ports, which nothing collects. Either all of it lands or
    /// none of it does.
    ///
    /// An address is held by the row alone, and the row is the only place the
    /// full address survives, because the key that enforces uniqueness is
    /// `(host, transport, port)` and drops it. A re-driven attempt therefore
    /// rebuilds the map it sent from its own rows, by one prefix scan on its
    /// idempotency key.
    ///
    /// Every condition [`Table::allocate_instance`] documents governs this
    /// call unchanged, including the key read that opens every pass: a key
    /// that already names an attempt takes neither a number nor an address,
    /// and that row is returned as it stands.
    ///
    /// # Errors
    ///
    /// Returns [`AddressAllocationError::InstanceNumbersExhausted`] and
    /// [`AddressAllocationError::Database`] on everything
    /// [`Table::allocate_instance`] returns, and
    /// [`AddressAllocationError::PortAllocationConflict`] where another owner
    /// already holds one of the addresses — which names that owner, because
    /// the loser of a commit race re-runs and reads the winner's row rather
    /// than reporting the bare conflict. A `bindings` naming one listener
    /// twice, or a listener with no key, is refused as a database error, as
    /// is a store missing the instance allocation, port allocation or core
    /// component column families, and so is a `request` that is not the one
    /// the attempt records — a differing host, target, configuration template
    /// or digest — or that asks for addresses other than `bindings`.
    /// An attempt whose `failure_kind` disagrees with its outcome — set where
    /// the outcome is not `Failed`, or unset where it is — is refused as a
    /// database error too, as [`Table::allocate_instance`] refuses it.
    pub fn allocate_instance_and_addrs(
        &self,
        attempt: &OperationAttempt,
        request: &InstallIntent,
        bindings: &[ListenerBinding],
    ) -> Result<OperationAttempt, AddressAllocationError> {
        let allocations = Table::<InstanceAllocation>::open(self.map.db)
            .context("the instance allocation column family is not registered")?;
        let ports = Table::<PortAllocation>::open(self.map.db)
            .context("the port allocation column families are not registered")?;
        let core_components = Table::<CoreComponent>::open(self.map.db)
            .context("the core component column family is not registered")?;
        crate::util::retry_on_contention(|| {
            loop {
                let txn = self.transaction();
                // The key check every pass begins with, and the first thing the
                // transaction does. A row under this key is the operator action
                // already recorded — by a drive that has just committed, or by one
                // that finished long ago — so it is the answer, and selecting a
                // number would make one action two instances. The read locks the
                // key, so a drive committing it after this point cannot slip in
                // between the check and the write: the commit below fails and the
                // re-run reads the row.
                //
                // It precedes every check below because those decide what may
                // take a *fresh* number, and a key that already names an attempt
                // takes none: the row is returned whatever the payload presented
                // alongside the key now says, which is what makes a re-drive
                // idempotent rather than a second chance to fail validation.
                if let Some(stored) = self.get_for_update(&attempt.idempotency_key, &txn)? {
                    return Ok(stored);
                }
                if attempt.action != Action::Install {
                    return Err(anyhow!(
                    "an instance number is taken by the install that creates the instance, and operation attempt {} is a {:?}",
                    attempt.idempotency_key,
                    attempt.action
                )
                .into());
                }
                if attempt.target.is_empty() {
                    return Err(anyhow!(
                        "operation attempt {} names no component to take an instance number for",
                        attempt.idempotency_key
                    )
                    .into());
                }
                // A core component is host-fixed infrastructure with no instance
                // dimension, so it takes no number. Refused from the package-id
                // alone, before any registry read, because the first install of
                // one meets a store with no row for it yet — which is exactly when
                // a number would be handed out that nothing ever asked for.
                if is_core_component(&attempt.target) {
                    return Err(anyhow!(
                    "component {} is a core component, and a core component has no instance dimension",
                    attempt.target
                )
                .into());
                }
                // What the attempt is has been judged; what it was submitted with
                // is judged here, before the store is touched. The row carries
                // the digest and template, but not the whole request, so this is
                // the one place that can tie it to the addresses being taken.
                check_request(attempt, request, bindings)?;
                // A component the registry holds is host-fixed infrastructure and
                // has no instance dimension, so there is no number to take for it
                // and its second install is refused by that registry's own single
                // row per pair rather than given one. Read inside the transaction,
                // and read for update, so a registration committing while this one
                // is open fails this commit instead of going unseen.
                if core_components.is_registered(&attempt.target, &attempt.host, &txn)? {
                    return Err(anyhow!(
                    "component {} is registered as a core component on host {}, and a core component has no instance dimension",
                    attempt.target,
                    attempt.host
                )
                .into());
                }
                let instance = allocations.allocate_with_transaction(
                    &attempt.host,
                    &attempt.target,
                    &attempt.idempotency_key,
                    &txn,
                )?;
                // The addresses follow the number their owner is keyed on, in the
                // transaction that took it.
                if !bindings.is_empty() {
                    ports.allocate_with_transaction(
                        &attempt.host,
                        &attempt.target,
                        instance,
                        &attempt.idempotency_key,
                        bindings,
                        &txn,
                    )?;
                }
                let mut allocated = attempt.clone();
                allocated.instance = Some(instance);
                if let Err(error) = self.upsert_with_transaction(&allocated, &txn) {
                    // A number this pass has just read as free cannot carry a
                    // live attempt of its own: a live attempt holds the number it
                    // names, so the allocation above would have skipped it. The
                    // one way the single-flight guard refuses a *fresh* number is
                    // a pass that lost the race — a winner committed between this
                    // pass's locking read of the number and the guard's read of
                    // the triple — and this transaction is already doomed to fail
                    // its commit on the very key that winner took. So the number
                    // is looked at again with this transaction rolled back, and a
                    // pass that finds it held by someone else retries exactly as
                    // the commit conflict below would have. Reporting the refusal
                    // instead would answer a lost race with a state the caller
                    // never asked about, on a number it was never given.
                    drop(txn);
                    if allocations
                        .get(&attempt.host, &attempt.target, instance)?
                        .is_some_and(|row| row.idempotency_key != attempt.idempotency_key)
                    {
                        continue;
                    }
                    return Err(error.into());
                }
                txn.commit().map_err(|error| {
                    AddressAllocationError::Database(
                        anyhow::Error::new(error).context("failed to store the operation attempt"),
                    )
                })?;
                return Ok(as_stored(allocated));
            }
        })
    }

    /// Stores an attempt within `txn`, releasing what it gives back, exactly
    /// as [`Table::upsert`] does, so that the write can be paired with another
    /// the caller has to land or lose together with it.
    ///
    /// The caller owns the commit, and with it the conflict retry: a commit
    /// that fails with `Resource busy:` means the whole transaction has to run
    /// again.
    ///
    /// Deliberately not public: a caller that owns the commit can abandon the
    /// transaction, and the public entry points are the ones that do not let
    /// half of it land. This exists for the composed transaction an allocation
    /// joins — the instance number the attempt takes, and the ports keyed on
    /// it — which has to be one transaction with the attempt write.
    ///
    /// # Errors
    ///
    /// Returns an error if the attempt's idempotency key is empty, if the
    /// attempt is non-terminal and a different attempt is already live for its
    /// `(host, target, instance)` triple, if it moves the row off a
    /// `(host, target, instance)` triple whose instance number the key still
    /// holds, or if the database operation fails.
    pub(super) fn upsert_with_transaction(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        if attempt.idempotency_key.is_empty() {
            bail!("an operation attempt key must not be empty");
        }
        let stored = self.get_for_update(&attempt.idempotency_key, txn)?;
        if let Some(stored) = stored.as_ref() {
            self.refuse_moving_off_an_allocation(stored, attempt, txn)?;
        }
        self.write_with_transaction(stored.as_ref(), attempt, txn)?;
        self.release_resources(attempt, txn)
    }

    /// Refuses a write that would move the row off the triple whose instance
    /// number its own key still holds.
    ///
    /// A re-drive is otherwise free to restate any field, which is what lets
    /// one row be finalized in place instead of a second being added. The
    /// instance number is the exception, because it is released through the
    /// attempt that names it and by `(host, target, instance)`: a row that
    /// walks to another triple while its number is still allocated carries
    /// that number's only release away with it, and nothing left can name the
    /// row again. Neither half of the alternative is better — releasing the
    /// number the stored row named would give it back on the strength of a
    /// record that no longer mentions it, and following the move with it would
    /// hand out a number for a pair that was never scanned. So the write is
    /// refused, and the caller either finishes the operation on the triple it
    /// took a number for, or drives the other triple under a key of its own.
    fn refuse_moving_off_an_allocation(
        &self,
        stored: &OperationAttempt,
        new: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        if (
            stored.host.as_str(),
            stored.target.as_str(),
            stored.instance,
        ) == (new.host.as_str(), new.target.as_str(), new.instance)
        {
            return Ok(());
        }
        let allocations = Table::<InstanceAllocation>::open(self.map.db)
            .context("the instance allocation column family is not registered")?;
        if allocations.holds_number_for(stored, txn)? {
            bail!(
                "operation attempt {} holds instance number {:?} for host {}, target {}, and cannot be re-driven onto host {}, target {}, instance {:?}",
                stored.idempotency_key,
                stored.instance,
                stored.host,
                stored.target,
                new.host,
                new.target,
                new.instance
            );
        }
        Ok(())
    }

    /// Releases within `txn` the resources `attempt` gives back, if the state
    /// it records gives any back.
    ///
    /// Every writer of a row goes through here, so the release is not a step a
    /// caller can skip: recording an attempt that ended owing nothing,
    /// discharging its `cleanup_state`, and confirming a removal each delete
    /// the instance allocation and the address rows keyed on it in the very
    /// transaction that records why. The alternative is a half state the
    /// schema forbids — a number or a port held by an attempt that nothing
    /// will revisit, or given back with no record saying so.
    ///
    /// The two allocations are released together, on the same three occasions
    /// and by the same write, which is what stops them drifting apart: an
    /// instance whose number is free while its ports are still held is a
    /// leak nothing collects, and the reverse is an install that starts and
    /// cannot bind.
    ///
    /// # Errors
    ///
    /// Returns an error if the instance or port allocation column families are
    /// not registered, or if the database operation fails.
    fn release_resources(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        Table::<PortAllocation>::open(self.map.db)
            .context("the port allocation column families are not registered")?
            .release_for_attempt(attempt, txn)?;
        Table::<InstanceAllocation>::open(self.map.db)
            .context("the instance allocation column family is not registered")?
            .release_for_attempt(attempt, txn)
    }

    /// Deletes the attempt with the given idempotency key, along with its
    /// index entries and the latest pointer, where one names it.
    ///
    /// This is for a row that should never have existed; a completed attempt
    /// is finalized in place and retained until [`Table::prune`] decides
    /// otherwise, not deleted. The key is not checked for emptiness, so this
    /// stays usable to clear a stray empty-key row that some other writer left
    /// behind.
    ///
    /// # Errors
    ///
    /// Returns an error if the latest-pointer column family is not
    /// registered, or if the database operation fails.
    pub fn delete(&self, idempotency_key: &str) -> Result<()> {
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            let key = idempotency_key.as_bytes();
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .context("cannot read the operation attempt")?
            else {
                return Ok(());
            };
            // A row that does not decode cannot name its index entries, and
            // leaving them is not an option: the single-flight entry is checked
            // as raw presence, so an orphan holds its triple's slot for good.
            // Reading them back out of the index space costs a scan of it,
            // which is the right trade on a repair path a sound row never
            // reaches.
            let (index_keys, pointer_keys) = match OperationAttempt::from_key_value(key, &value) {
                Ok(attempt) => (index_keys(&attempt)?, self.pointer_keys_held_by(&attempt)?),
                Err(_) => (self.index_keys_naming(key)?, self.pointer_keys_naming(key)?),
            };
            for index_key in index_keys {
                // The owed-cleanup key carries no idempotency key, so the
                // entry this row wrote may since have come to name another
                // attempt of the same triple. Dropping it then would lose
                // that attempt's obligation silently, so an entry goes only
                // while it still names this row.
                let holder = txn
                    .get_for_update_cf(self.map.cf, &index_key, EXCLUSIVE)
                    .context("cannot read the index")?;
                if holder.is_some_and(|holder| holder != key) {
                    continue;
                }
                self.map.delete_with_transaction(&index_key, &txn)?;
            }
            let latest = self.latest_pointer()?;
            for pointer_key in pointer_keys {
                latest.delete_with_transaction(&pointer_key, &txn)?;
            }
            self.map.delete_with_transaction(key, &txn)?;
            txn.commit()
                .context("failed to delete the operation attempt")?;
            Ok(())
        })
    }

    /// Finalizes every non-terminal attempt whose deadline had passed at
    /// `instant`, and returns how many it finalized.
    ///
    /// A finalized attempt gets `outcome = Some(Outcome::Failed)` and
    /// `failure_kind = Some(FailureKind::NoConfirmation)` — no confirmation
    /// arrived before the deadline, the one kind this crate decides rather
    /// than the caller — and `finalized_at` together with the latest pointer
    /// where it owes no cleanup: `phase`, `retry_policy` and above all
    /// `cleanup_state` are left as they were. Clearing an owed cleanup here is
    /// what would orphan a minted bootroot identity, so the sweep never does
    /// it. The attempt leaves the
    /// non-terminal index, which frees the single-flight slot, and stays in
    /// the owed-cleanup index for `review` to discharge once the registrar is
    /// reachable. A host that never returns therefore leaks neither the slot
    /// nor the record of what is still owed.
    ///
    /// An expired attempt that owes no cleanup is one of the three writes that
    /// release an instance number, so the sweep gives back what each attempt
    /// it finalizes holds, in the transaction that finalizes it. One still
    /// owing a cleanup keeps its number until the discharge, exactly as it
    /// keeps the record of what is owed.
    ///
    /// `instant` is the caller's, and the sweep reads no clock of its own, so
    /// a second run over already-swept state finalizes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored value is invalid, if the sweep stamps
    /// `finalized_at` and the latest-pointer column family is not registered,
    /// or if the database operation fails.
    pub fn sweep_expired(&self, instant: Timestamp) -> Result<usize> {
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            let mut finalized = 0;
            for expired in self.expired_attempts(instant)? {
                // A row stays in the `expires_at` index once it is finalized,
                // so the whole retained history of a past deadline comes back
                // on every later sweep. Dropping the terminal ones before the
                // lock keeps a sweep from reading and validating each of them
                // again; the re-read below is what actually decides.
                if expired.is_terminal() {
                    continue;
                }
                let Some(stored) = self.get_for_update(&expired.idempotency_key, &txn)? else {
                    continue;
                };
                if stored.is_terminal() || stored.expires_at > instant {
                    continue;
                }
                let mut failed = stored.clone();
                failed.outcome = Some(Outcome::Failed);
                failed.failure_kind = Some(FailureKind::NoConfirmation);
                // Nothing owed means the attempt is finished with, so the
                // same write stamps it and moves the pointer. One that still
                // owes a cleanup is terminal and not finished, and stays out
                // of reach of the retention sweep until the discharge.
                if failed.cleanup_state.is_none() {
                    failed.finalized_at = Some(instant);
                }
                self.write_with_transaction(Some(&stored), &failed, &txn)?;
                self.release_resources(&failed, &txn)?;
                finalized += 1;
            }
            txn.commit()
                .context("failed to sweep the expired operation attempts")?;
            Ok(finalized)
        })
    }

    /// Removes the terminal attempts that `bound` no longer keeps, and returns
    /// how many it removed.
    ///
    /// Two keep-rules come first, and they are a floor rather than a
    /// preference: the attempt the latest pointer names for each `(host,
    /// target, instance)` triple is kept however far it is past either bound,
    /// and an attempt that is still non-terminal or still owes a
    /// `cleanup_state` is never removed at all. Only a terminal attempt that
    /// the pointer does not name is ever eligible, and it goes once it exceeds
    /// [`RetentionBound::max_age`] or [`RetentionBound::max_terminal_per_triple`].
    /// An attempt exactly at either bound is kept.
    ///
    /// "The current attempt" is the pointer's answer and nothing else, which
    /// is the finalization that committed last. Nothing here compares
    /// timestamps to find it, so two attempts finalized in the same nanosecond
    /// need no tie-break. Where the pointer names nothing — no attempt of the
    /// triple has been finalized — the rule falls back to the greatest
    /// `(finalized_at, idempotency_key)` pair, which is also the order the
    /// count bound counts down from.
    ///
    /// Because it never removes the row the pointer names, the delete is a
    /// single row and needs no pairing with a pointer write.
    ///
    /// Every input the outcome depends on is a parameter of the call: the
    /// prune reads no wall clock and no configuration, so running it twice
    /// with the same arguments removes nothing the second time.
    ///
    /// The same transaction also drops the idempotency key of every attempt it
    /// removes from each system log collector row holding it, so the attempts
    /// and those keys go together or not at all. A row is otherwise left as
    /// it is, and a row left with no key stays.
    ///
    /// # Errors
    ///
    /// Returns an error if a stored value is invalid, if the latest-pointer or
    /// the system log collectors column family is not registered, or if the
    /// database operation fails.
    pub fn prune(&self, bound: RetentionBound, instant: Timestamp) -> Result<usize> {
        crate::util::retry_on_contention(|| {
            let txn = self.transaction();
            let mut removed = 0;
            let mut removed_keys = HashSet::new();
            for attempt in self.prunable(bound, instant)? {
                let Some(stored) = self.get_for_update(&attempt.idempotency_key, &txn)? else {
                    continue;
                };
                if stored != attempt {
                    continue;
                }
                // The ranking above read the pointer outside this
                // transaction. Reading it again here locks it, so a
                // finalization that has moved it onto this attempt since is
                // seen, and one that moves it during the commit fails the
                // commit rather than leaving the pointer naming a row this
                // delete took.
                if self.pointer_names(&stored, &txn)? {
                    continue;
                }
                self.remove_with_transaction(&stored, &txn)?;
                removed += 1;
                removed_keys.insert(stored.idempotency_key);
            }
            SystemLogCollectorTable::open(self.map.db)
                .context("the system log collectors column family is not registered")?
                .drop_install_keys(&txn, &removed_keys)?;
            txn.commit()
                .context("failed to prune the operation attempts")?;
            Ok(removed)
        })
    }

    /// Returns the terminal attempts that neither keep-rule holds on to and
    /// that exceed `bound`.
    fn prunable(&self, bound: RetentionBound, instant: Timestamp) -> Result<Vec<OperationAttempt>> {
        let mut by_triple: HashMap<(String, String, Option<u32>), Vec<OperationAttempt>> =
            HashMap::new();
        for attempt in self.iter(Direction::Forward, None) {
            let attempt = attempt?;
            // A non-terminal attempt is kept whatever the bound says.
            if !attempt.is_terminal() {
                continue;
            }
            by_triple
                .entry((
                    attempt.host.clone(),
                    attempt.target.clone(),
                    attempt.instance,
                ))
                .or_default()
                .push(attempt);
        }

        let mut prunable = Vec::new();
        for ((host, target, instance), mut attempts) in by_triple {
            // Greatest `(finalized_at, idempotency_key)` first, which is the
            // order the count bound counts down from.
            attempts.sort_unstable_by(|a, b| {
                b.finalized_at
                    .cmp(&a.finalized_at)
                    .then_with(|| b.idempotency_key.cmp(&a.idempotency_key))
            });
            // The current attempt is whichever the pointer names, whatever
            // its timestamps say, so it takes rank 1 from whoever sorted
            // there. Only where the pointer names nothing does the order
            // above decide which attempt the first keep-rule holds on to.
            if let Some(pointed_at) = self.pointed_at_key(&host, &target, instance)?
                && let Some(index) = attempts
                    .iter()
                    .position(|attempt| attempt.idempotency_key == pointed_at)
            {
                let current = attempts.remove(index);
                attempts.insert(0, current);
            }
            for (index, attempt) in attempts.into_iter().enumerate() {
                let rank = index + 1;
                if rank == 1 || attempt.cleanup_state.is_some() {
                    continue;
                }
                // Every attempt past this point is terminal and owes nothing,
                // so it carries a finalization instant.
                let Some(finalized_at) = attempt.finalized_at else {
                    continue;
                };
                let too_old = instant.duration_since(finalized_at) > bound.max_age;
                let too_many = rank > bound.max_terminal_per_triple;
                if too_old || too_many {
                    prunable.push(attempt);
                }
            }
        }
        Ok(prunable)
    }

    /// Reads the rows an index key space points at.
    ///
    /// `cutoff`, where given, stops the scan at the first entry whose
    /// timestamp is past it. The scan runs in key order and the timestamp
    /// leads the key, so nothing beyond that entry is within the cutoff
    /// either.
    fn attempts_in_index(
        &self,
        prefix: &[u8],
        cutoff: Option<&[u8]>,
    ) -> Result<Vec<OperationAttempt>> {
        let mut readopts = ReadOptions::default();
        readopts.set_iterate_range(rocksdb::PrefixRange(prefix));
        let iter = self
            .map
            .db
            .iterator_cf_opt(self.map.cf, readopts, IteratorMode::Start);

        let mut attempts = Vec::new();
        for entry in iter {
            let (key, value) = entry.context("cannot read the index")?;
            if let Some(cutoff) = cutoff {
                let timestamp = key
                    .get(prefix.len()..prefix.len() + TIMESTAMP_LEN)
                    .context("the index holds a key without a timestamp")?;
                if timestamp > cutoff {
                    break;
                }
            }
            let idempotency_key = std::str::from_utf8(&value)
                .context("the index holds an invalid idempotency key")?;
            if let Some(attempt) = self.get(idempotency_key)? {
                attempts.push(attempt);
            }
        }
        Ok(attempts)
    }

    /// Returns every index entry that names `idempotency_key`.
    ///
    /// This scans the whole index space, so it is only for the repair path in
    /// [`Table::delete`], where the row is unreadable and there is nothing
    /// left to derive its entries from. The idempotency key is unique, so no
    /// entry of another row can name it.
    fn index_keys_naming(&self, idempotency_key: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut readopts = ReadOptions::default();
        readopts.set_iterate_lower_bound([RESERVED]);
        let iter = self
            .map
            .db
            .iterator_cf_opt(self.map.cf, readopts, IteratorMode::Start);

        let mut keys = Vec::new();
        for entry in iter {
            let (key, value) = entry.context("cannot read the index")?;
            if value.as_ref() == idempotency_key {
                keys.push(key.to_vec());
            }
        }
        Ok(keys)
    }

    /// Reads an attempt within a transaction, locking its key.
    fn get_for_update(
        &self,
        idempotency_key: &str,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<Option<OperationAttempt>> {
        let key = idempotency_key.as_bytes();
        let Some(value) = txn
            .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
            .context("cannot read the operation attempt")?
        else {
            return Ok(None);
        };
        Ok(Some(OperationAttempt::from_key_value(key, &value)?))
    }

    /// Writes `new` and brings every index in line with it, dropping whatever
    /// entries `stored` — the row currently held under the same key, if any —
    /// owned and no longer does.
    fn write_with_transaction(
        &self,
        stored: Option<&OperationAttempt>,
        new: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        if new.finalized_at.is_some() != new.is_fully_discharged() {
            bail!(
                "an operation attempt carries a finalization instant exactly when it is terminal and owes no cleanup"
            );
        }
        if new.failure_kind.is_some() != (new.outcome == Some(Outcome::Failed)) {
            bail!(
                "an operation attempt carries a failure kind exactly when its outcome is `Failed`"
            );
        }
        // An install is the one action submitted with a request the client
        // holds across retries, so it is the one action that records that
        // request's digest. Without it the resubmission has nothing to
        // compare and allocates a second instance instead of returning the
        // first; with it under any other action there is nothing the digest
        // could ever be compared against.
        if (new.action == Action::Install) != new.install_intent.is_some() {
            bail!(
                "an install records the digest of the request it was submitted with, and no other action does"
            );
        }
        check_send_fields(new)?;
        // An install is keyed by the request key the client supplied, and that
        // is the only shape `resolve_request_key` can reach a row under: a key
        // it refuses as malformed leaves the row unfindable.
        if new.install_intent.is_some() && !is_uuid_v4(&new.idempotency_key) {
            return Err(RequestKeyError::MalformedRequestKey {
                request_key: new.idempotency_key.clone(),
            }
            .into());
        }
        // `resolve_request_key` answers before the write and outside it, so
        // two requests carrying one key can both find it free. The row this
        // write replaces is read under an exclusive lock, and the loser of
        // that race re-reads the winner's row instead of committing over it,
        // so comparing the digests here is what makes the create-or-resolve
        // decision atomic with the write: the second request is refused as a
        // reuse rather than replacing the first attempt's record and stranding
        // the allocations that hang off it. An attempt's own re-writes carry
        // the digest unchanged, and a change in whether one is carried at all
        // is a change of action, which is a different request too.
        if let Some(stored) = stored
            && stored.install_intent != new.install_intent
        {
            return Err(RequestKeyError::RequestKeyReused {
                request_key: new.idempotency_key.clone(),
            }
            .into());
        }
        let keys = index_keys(new)?;
        if let Some(stored) = stored {
            for key in index_keys(stored)? {
                if keys.contains(&key) {
                    continue;
                }
                // The owed-cleanup key carries no idempotency key, so a
                // second attempt owing a cleanup for one triple overwrites
                // the entry. Dropping an entry that has come to name another
                // row would lose that row's obligation silently, so a stale
                // key goes only while it still names this attempt.
                let holder = txn
                    .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                    .context("cannot read the index")?;
                if holder.is_some_and(|holder| holder != new.idempotency_key.as_bytes()) {
                    continue;
                }
                self.map.delete_with_transaction(&key, txn)?;
            }
        }
        // The pointer lives in a column family of its own, so it is not among
        // the index keys above and nothing there sweeps it up. A row that
        // moves to another triple leaves the pointer it stamped naming it,
        // and `latest_attempt` for the triple it left would answer with a row
        // whose own fields name a different one.
        let pointer_key = latest_pointer_key(&new.host, &new.target, new.instance)?;
        let vacated = match stored {
            Some(stored) => {
                let vacated = latest_pointer_key(&stored.host, &stored.target, stored.instance)?;
                (vacated != pointer_key).then_some(vacated)
            }
            None => None,
        };
        if let Some(vacated) = &vacated {
            let latest = self.latest_pointer()?;
            let holder = txn
                .get_for_update_cf(latest.cf, vacated, EXCLUSIVE)
                .context("cannot read the latest pointer")?;
            if holder.is_some_and(|holder| holder == new.idempotency_key.as_bytes()) {
                latest.delete_with_transaction(vacated, txn)?;
            }
        }
        // Read after that removal, so that a row moving to another triple, or
        // becoming terminal, is not held up by the slot it is giving up.
        if !new.is_terminal() {
            let key = non_terminal_key(&new.host, &new.target, new.instance)?;
            if let Some(holder) = txn
                .get_for_update_cf(self.map.cf, &key, EXCLUSIVE)
                .context("cannot read the non-terminal index")?
                && holder.as_slice() != new.idempotency_key.as_bytes()
            {
                bail!(
                    "another operation attempt is already live for host {}, target {} and instance {:?}",
                    new.host,
                    new.target,
                    new.instance
                );
            }
        }
        self.map
            .put_with_transaction(new.record_key(), &new.record_value(), txn)?;
        for key in keys {
            self.map
                .put_with_transaction(&key, new.idempotency_key.as_bytes(), txn)?;
        }
        // The row and the pointer are two column families and one
        // transaction. A crash between them would leave a pointer naming an
        // attempt that is no longer current, silently, because nothing else
        // records which attempt is latest.
        //
        // The write that stamps the finalization is what moves the pointer,
        // along with one that carries an already-finalized row to another
        // triple, which is the one other way a triple's latest attempt
        // changes. A re-write of a row finalized earlier is neither: it
        // finalizes nothing, and stamping the pointer again would name it
        // current over an attempt that finalized after it.
        let newly_finalized = stored.is_none_or(|stored| stored.finalized_at.is_none());
        if new.finalized_at.is_some() && (newly_finalized || vacated.is_some()) {
            self.latest_pointer()?.put_with_transaction(
                &pointer_key,
                new.idempotency_key.as_bytes(),
                txn,
            )?;
        }
        Ok(())
    }

    /// Returns the column family holding the latest pointers.
    fn latest_pointer(&self) -> Result<Map<'_>> {
        Map::open(self.map.db, super::OPERATION_ATTEMPT_LATEST)
            .context("the latest operation attempt column family is not registered")
    }

    /// Returns the idempotency key the latest pointer holds for the triple.
    fn pointed_at_key(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<Option<String>> {
        let key = latest_pointer_key(host, target, instance)?;
        let latest = self.latest_pointer()?;
        let Some(idempotency_key) = latest.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(
            std::str::from_utf8(idempotency_key.as_ref())
                .context("the latest pointer holds an invalid idempotency key")?
                .to_string(),
        ))
    }

    /// Returns the attempt the latest pointer names for the triple.
    ///
    /// Private, because the pointer is the last of the three steps
    /// [`Table::latest_attempt`] takes and not an answer on its own: a
    /// terminal attempt still owing a cleanup has no pointer entry, so a
    /// reader that came here directly would be told about a superseded
    /// attempt while newer work is still owed.
    fn pointed_at_attempt(
        &self,
        host: &str,
        target: &str,
        instance: Option<u32>,
    ) -> Result<Option<OperationAttempt>> {
        let Some(idempotency_key) = self.pointed_at_key(host, target, instance)? else {
            return Ok(None);
        };
        self.get(&idempotency_key)
    }

    /// Returns the latest-pointer key of the attempt's triple, if the pointer
    /// there names this attempt, and nothing otherwise.
    ///
    /// At most one pointer can name a row: the pointer is keyed by the
    /// triple, and a row names one triple.
    fn pointer_keys_held_by(&self, attempt: &OperationAttempt) -> Result<Vec<Vec<u8>>> {
        let pointed_at = self.pointed_at_key(&attempt.host, &attempt.target, attempt.instance)?;
        if pointed_at.as_deref() != Some(attempt.idempotency_key.as_str()) {
            return Ok(Vec::new());
        }
        Ok(vec![latest_pointer_key(
            &attempt.host,
            &attempt.target,
            attempt.instance,
        )?])
    }

    /// Returns whether the latest pointer names this attempt, locking the
    /// pointer entry for the duration of `txn`.
    ///
    /// This is the transactional form of the rank-1 keep-rule that
    /// [`Table::prunable`] applies, and it is what makes "the prune never
    /// removes the row the pointer names" hold against a concurrent
    /// finalization rather than only against the snapshot the ranking read.
    fn pointer_names(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<bool> {
        let key = latest_pointer_key(&attempt.host, &attempt.target, attempt.instance)?;
        let latest = self.latest_pointer()?;
        let Some(named) = txn
            .get_for_update_cf(latest.cf, &key, EXCLUSIVE)
            .context("cannot read the latest pointer")?
        else {
            return Ok(false);
        };
        Ok(named == attempt.idempotency_key.as_bytes())
    }

    /// Returns every latest-pointer key naming `idempotency_key`.
    ///
    /// This scans the pointer family, so it is only for the repair path in
    /// [`Table::delete`], where the row is unreadable and there is nothing
    /// left to derive its triple from.
    fn pointer_keys_naming(&self, idempotency_key: &[u8]) -> Result<Vec<Vec<u8>>> {
        let latest = self.latest_pointer()?;
        let iter = latest.db.iterator_cf(latest.cf, IteratorMode::Start);

        let mut keys = Vec::new();
        for entry in iter {
            let (key, value) = entry.context("cannot read the latest pointer")?;
            if value.as_ref() == idempotency_key {
                keys.push(key.to_vec());
            }
        }
        Ok(keys)
    }

    /// Deletes an attempt and every index entry it owns.
    fn remove_with_transaction(
        &self,
        attempt: &OperationAttempt,
        txn: &Transaction<'_, OptimisticTransactionDB>,
    ) -> Result<()> {
        for key in index_keys(attempt)? {
            self.map.delete_with_transaction(&key, txn)?;
        }
        self.map
            .delete_with_transaction(attempt.idempotency_key.as_bytes(), txn)
    }
}

#[cfg(test)]
mod tests;
