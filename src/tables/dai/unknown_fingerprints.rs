//! Unknown fingerprints and customer-scoped operator labels.
//!
//! Index writers serialize on the customer guard. Label changes compute all
//! indexed devices in the same transaction: a stopped writer leaves either
//! the old state everywhere or the new state everywhere, without pending work.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

use anyhow::{Context, Result};
use aws_lc_rs::digest;
use review_protocol::types::DaiObservationBody;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, DaiPage, DaiPageRequest, DaiRead, KeyReader, KeyWriter, Txn,
    classify::Classifier,
    customer_key,
    device::{ChangeSource, DeviceEdits, DeviceRow, IdentifierKind, device_prefix},
    device_read::page,
    observed::{AttributeRow, ObservedRow, fingerprint_prefix},
    operator::checked_classification,
};
use crate::classification::{
    DaiDeviceType, DaiOperatorClassification, DaiOsFamily, Matcher, PackVersion, class_id_text,
    raised_ttl,
};

// Deterministic interleaving after a read has fixed its snapshot.
#[cfg(test)]
thread_local! {
    static AFTER_READ_SNAPSHOT: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn set_after_read_snapshot_hook(hook: super::TestHook) {
    AFTER_READ_SNAPSHOT.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
pub(super) fn run_after_read_snapshot_hook(db: &rocksdb::OptimisticTransactionDB) {
    if let Some(hook) = AFTER_READ_SNAPSHOT.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// A fingerprint kind, in classification priority order.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DaiFingerprintKind {
    Dhcp,
    Syn,
}

/// The classification fields a fingerprint label may set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiFingerprintLabelFields {
    pub device_type: Option<DaiDeviceType>,
    pub os_family: Option<DaiOsFamily>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub vendor: Option<String>,
}

impl DaiFingerprintLabelFields {
    fn operator(&self) -> DaiOperatorClassification {
        DaiOperatorClassification {
            device_type: self.device_type,
            os_family: self.os_family,
            os_name: self.os_name.clone(),
            os_version: self.os_version.clone(),
            vendor: self.vendor.clone(),
            ..Default::default()
        }
    }
}

/// A customer's fingerprint label, including its memo and set time.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiFingerprintLabel {
    pub fields: DaiFingerprintLabelFields,
    pub memo: String,
    /// Nanoseconds since the UNIX epoch; memo-only edits preserve this time.
    pub set_at: i64,
}

/// A refusal to change a fingerprint label; vocabulary refusals retain their
/// individual typed device error variants in the error chain.
#[derive(Debug, thiserror::Error)]
pub enum DaiFingerprintLabelError {
    #[error("unknown fingerprint")]
    UnknownFingerprint,
    #[error("a fingerprint label must set a classification field")]
    EmptyLabel,
}

/// A list cursor: descending device count, kind, then lowercase hash.
pub type DaiFingerprintPageKey = (Reverse<usize>, DaiFingerprintKind, String);

/// An unknown fingerprint, or a labelled fingerprint still kept after matching.
#[derive(Clone, Debug, PartialEq)]
pub struct DaiUnknownFingerprint {
    pub kind: DaiFingerprintKind,
    pub fingerprint_hash: String,
    pub fingerprint: serde_json::Value,
    pub devices: usize,
    /// UTC date in YYYY-MM-DD form.
    pub first_seen: String,
    /// UTC date in YYYY-MM-DD form.
    pub last_seen: String,
    pub label: Option<DaiFingerprintLabel>,
    pub matched_by_pack: bool,
}

/// An export row containing only portable fingerprint and classification data.
#[derive(Clone, Debug, Serialize)]
pub struct DaiFingerprintExportRow {
    pub kind: DaiFingerprintKind,
    pub fingerprint: serde_json::Value,
    pub fingerprint_hash: String,
    pub devices: usize,
    pub first_seen: String,
    pub last_seen: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<serde_json::Value>,
}

/// Export rows and the applied pack version, captured in one snapshot.
#[derive(Clone, Debug)]
pub struct DaiFingerprintExport {
    pub pack_version: Option<PackVersion>,
    pub rows: Vec<DaiFingerprintExportRow>,
}

#[derive(Deserialize, Serialize)]
struct FingerprintRow {
    // JSON is stored as text because bincode cannot deserialize serde_json::Value.
    value: String,
    first_seen: i64,
    last_seen: i64,
}

pub(super) fn identity(
    body: &DaiObservationBody,
) -> Result<Option<(DaiFingerprintKind, String, serde_json::Value)>> {
    let (kind, value) = match body {
        DaiObservationBody::DhcpFingerprint {
            param_req_list,
            class_id,
            ..
        } => {
            let text = class_id_text(class_id);
            (
                DaiFingerprintKind::Dhcp,
                serde_json::json!({"param_req_list": param_req_list, "class_id": (!text.is_empty()).then_some(text)}),
            )
        }
        DaiObservationBody::SynFingerprint {
            ip_ttl,
            df,
            window,
            window_scale,
            mss,
            options,
            ..
        } => (
            DaiFingerprintKind::Syn,
            serde_json::json!({"ttl": raised_ttl(*ip_ttl), "df": df, "window": window, "window_scale": window_scale, "mss": mss, "options": options}),
        ),
        _ => return Ok(None),
    };
    // These objects contain ASCII keys, strings and small integers only.
    // Explicitly sort keys: a transitive dependency enables serde_json's
    // preserve_order feature. String escaping and small integer encoding
    // are JCS for this restricted schema (there are no floating points).
    let sorted: BTreeMap<_, _> = value
        .as_object()
        .context("fingerprint identity must be an object")?
        .iter()
        .collect();
    let bytes = serde_json::to_vec(&sorted).context("encoding fingerprint identity")?;
    let hash = data_encoding::HEXLOWER.encode(digest::digest(&digest::SHA256, &bytes).as_ref());
    Ok(Some((kind, hash, value)))
}

fn key(customer: u32, kind: DaiFingerprintKind, hash: &str) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .u32(match kind {
            DaiFingerprintKind::Dhcp => 0,
            DaiFingerprintKind::Syn => 1,
        })
        .str(hash)
        .finish()
}

fn decode(key: &[u8]) -> Result<(DaiFingerprintKind, String, Option<Uuid>)> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let kind = match reader.u32()? {
        0 => DaiFingerprintKind::Dhcp,
        1 => DaiFingerprintKind::Syn,
        _ => anyhow::bail!("invalid stored fingerprint kind"),
    };
    let hash = reader.str()?;
    // Index keys append the UUID encoding to the complete fingerprint key.
    let device = reader.uuid().ok();
    Ok((kind, hash, device))
}

fn device_key(customer: u32, kind: DaiFingerprintKind, hash: &str, device: Uuid) -> Vec<u8> {
    let mut prefix = key(customer, kind, hash);
    prefix.extend(KeyWriter::default().uuid(device).finish());
    prefix
}

// The membership family also holds a reverse directory under reserved tag 2;
// tags 0 and 1 are the forward DHCP and SYN keys. Each directory contains only
// this device's fingerprint prefixes. Both directions are replaced atomically.
fn reverse_key(customer: u32, device: Uuid) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer)
        .u32(2)
        .uuid(device)
        .finish()
}

fn date(time: i64) -> Result<String> {
    Ok(jiff::Timestamp::from_nanosecond(i128::from(time))?
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date()
        .to_string())
}

impl Dai<'_> {
    fn fingerprint_sources(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
        row: &DeviceRow,
    ) -> Result<Vec<ObservedRow>> {
        let mut sources = Vec::new();
        for id in &row.identifiers {
            if id.kind == IdentifierKind::Mac {
                for (_, value) in Self::scan(
                    &self.fingerprints,
                    reader,
                    &fingerprint_prefix(customer, &id.value),
                )? {
                    sources.push(super::super::deserialize(&value)?);
                }
            }
        }
        for (_, value) in Self::scan(&self.attributes, reader, &device_prefix(customer, device))? {
            let row: AttributeRow = super::super::deserialize(&value)?;
            sources.push(row.observed);
        }
        Ok(sources)
    }

    fn prune_fingerprints(&self, txn: &Txn<'_>, touched: &BTreeSet<Vec<u8>>) -> Result<()> {
        for prefix in touched {
            let members = Self::scan(&self.unknown_fingerprint_devices, txn, prefix)?;
            if members.is_empty() {
                if Self::get_row::<DaiFingerprintLabel>(txn, &self.fingerprint_labels, prefix)?
                    .is_none()
                {
                    Self::delete_row(txn, &self.unknown_fingerprints, prefix)?;
                }
                // Label-only rows retain the last dates of their sources.
                continue;
            }
            let mut bounds = (i64::MAX, i64::MIN);
            for (_, bytes) in members {
                let (first, last): (i64, i64) = super::super::deserialize(&bytes)?;
                bounds.0 = bounds.0.min(first);
                bounds.1 = bounds.1.max(last);
            }
            if let Some(mut row) =
                Self::get_row::<FingerprintRow>(txn, &self.unknown_fingerprints, prefix)?
            {
                row.first_seen = bounds.0;
                row.last_seen = bounds.1;
                Self::put_row(txn, &self.unknown_fingerprints, prefix, &row)?;
            }
        }
        Ok(())
    }

    /// Rebuilds memberships using each computed or deleted device's directory,
    /// then recalculates each touched fingerprint's dates from the final index.
    pub(super) fn rebuild_unknown_fingerprints(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        devices: &BTreeMap<Uuid, Option<&DeviceRow>>,
        matcher: &Matcher,
    ) -> Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        self.lock_customer(txn, customer)?;
        let mut touched = BTreeSet::new();
        for &device in devices.keys() {
            let directory = reverse_key(customer, device);
            if let Some(prefixes) = Self::get_row::<BTreeSet<Vec<u8>>>(
                txn,
                &self.unknown_fingerprint_devices,
                &directory,
            )? {
                for prefix in prefixes {
                    let mut index = prefix.clone();
                    index.extend(KeyWriter::default().uuid(device).finish());
                    Self::delete_row(txn, &self.unknown_fingerprint_devices, &index)?;
                    touched.insert(prefix);
                }
                Self::delete_row(txn, &self.unknown_fingerprint_devices, &directory)?;
            }
        }
        // Prune only after all replacement memberships are present, including
        // when identifiers move between two devices in this batch.
        for (&device, row) in devices {
            let Some(row) = row else {
                continue;
            };
            let mut memberships = BTreeMap::<Vec<u8>, (i64, i64)>::new();
            for source in self.fingerprint_sources(txn, customer, device, row)? {
                let Some((kind, hash, value)) = identity(&source.body)? else {
                    continue;
                };
                let prefix = key(customer, kind, &hash);
                let label =
                    Self::get_row::<DaiFingerprintLabel>(txn, &self.fingerprint_labels, &prefix)?;
                if matcher.fingerprint_matches(&source.body) && label.is_none() {
                    continue;
                }
                let mut stored =
                    Self::get_row::<FingerprintRow>(txn, &self.unknown_fingerprints, &prefix)?
                        .unwrap_or(FingerprintRow {
                            value: serde_json::to_string(&value)
                                .context("encoding stored fingerprint")?,
                            first_seen: source.first_seen,
                            last_seen: source.last_seen,
                        });
                stored.first_seen = stored.first_seen.min(source.first_seen);
                stored.last_seen = stored.last_seen.max(source.last_seen);
                Self::put_row(txn, &self.unknown_fingerprints, &prefix, &stored)?;
                let bounds = memberships
                    .entry(prefix.clone())
                    .or_insert((source.first_seen, source.last_seen));
                bounds.0 = bounds.0.min(source.first_seen);
                bounds.1 = bounds.1.max(source.last_seen);
                touched.insert(prefix);
            }
            for (prefix, bounds) in &memberships {
                let mut index = prefix.clone();
                index.extend(KeyWriter::default().uuid(device).finish());
                Self::put_row(txn, &self.unknown_fingerprint_devices, &index, bounds)?;
            }
            if !memberships.is_empty() {
                Self::put_row(
                    txn,
                    &self.unknown_fingerprint_devices,
                    &reverse_key(customer, device),
                    &memberships.into_keys().collect::<BTreeSet<_>>(),
                )?;
            }
        }
        self.prune_fingerprints(txn, &touched)
    }

    pub(super) fn widen_unknown_fingerprint(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        source: &ObservedRow,
    ) -> Result<()> {
        let Some((kind, hash, _)) = identity(&source.body)? else {
            return Ok(());
        };
        self.lock_customer(txn, customer)?;
        let prefix = key(customer, kind, &hash);
        let index = device_key(customer, kind, &hash, device);
        // Only sources belonging to indexed devices contribute dates, just as
        // in a rebuild. New memberships are installed by the ensuing compute.
        let Some((first, last)) =
            Self::get_row::<(i64, i64)>(txn, &self.unknown_fingerprint_devices, &index)?
        else {
            return Ok(());
        };
        Self::put_row(
            txn,
            &self.unknown_fingerprint_devices,
            &index,
            &(first.min(source.first_seen), last.max(source.last_seen)),
        )?;
        if let Some(mut stored) =
            Self::get_row::<FingerprintRow>(txn, &self.unknown_fingerprints, &prefix)?
        {
            stored.first_seen = stored.first_seen.min(source.first_seen);
            stored.last_seen = stored.last_seen.max(source.last_seen);
            Self::put_row(txn, &self.unknown_fingerprints, &prefix, &stored)?;
        }
        Ok(())
    }

    pub(super) fn fingerprint_operator_layers(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
        row: &DeviceRow,
    ) -> Result<(DaiOperatorClassification, (bool, bool, bool))> {
        let mut labels = BTreeMap::new();
        for source in self.fingerprint_sources(reader, customer, device, row)? {
            let Some((kind, hash, _)) = identity(&source.body)? else {
                continue;
            };
            if let Some(bytes) =
                reader.value(&self.fingerprint_labels, &key(customer, kind, &hash))?
            {
                let label: DaiFingerprintLabel = super::super::deserialize(&bytes)?;
                labels.insert((kind, Reverse(label.set_at), hash), label.fields);
            }
        }
        let mut set = row.operator_classification.clone();
        let mut origins = (false, false, false);
        if set.device_type.is_none()
            && let Some(value) = labels.values().find_map(|l| l.device_type)
        {
            set.device_type = Some(value);
            origins.0 = true;
        }
        if set.vendor.is_none()
            && let Some(value) = labels.values().find_map(|l| l.vendor.as_ref())
        {
            set.vendor = Some(value.clone());
            origins.1 = true;
        }
        if set.os_family.is_none()
            && set.os_name.is_none()
            && let Some(label) = labels
                .values()
                .find(|l| l.os_family.is_some() || l.os_name.is_some())
        {
            set.os_family = label.os_family;
            set.os_name.clone_from(&label.os_name);
            set.os_version.clone_from(&label.os_version);
            origins.2 = true;
        }
        Ok((set, origins))
    }

    pub(super) fn fingerprint_has_device(
        &self,
        reader: &impl DaiRead,
        customer: u32,
        kind: DaiFingerprintKind,
        hash: &str,
        device: Uuid,
    ) -> Result<bool> {
        Ok(reader
            .value(
                &self.unknown_fingerprint_devices,
                &device_key(customer, kind, hash, device),
            )?
            .is_some())
    }

    pub(crate) fn change_fingerprint_label(
        &self,
        customer: u32,
        kind: DaiFingerprintKind,
        hash: &str,
        given: Option<(&DaiFingerprintLabelFields, &str)>,
        now: i64,
    ) -> Result<()> {
        self.write_operation(|txn| {
            // The guard also serializes devices acquiring this fingerprint,
            // merges, retention and memo-only sightings with the index scan.
            let prefix = key(customer, kind, hash);
            if Self::get_row::<FingerprintRow>(txn, &self.unknown_fingerprints, &prefix)?.is_none()
            {
                return Err(DaiFingerprintLabelError::UnknownFingerprint.into());
            }
            let classifier = Classifier::new(now);
            let old = Self::get_row::<DaiFingerprintLabel>(txn, &self.fingerprint_labels, &prefix)?;
            let new = if let Some((fields, memo)) = given {
                if fields == &DaiFingerprintLabelFields::default() {
                    return Err(DaiFingerprintLabelError::EmptyLabel.into());
                }
                // A name's family is filled at the initial validation. Equal
                // fields and memo-only edits retain that family even if the
                // applied vocabulary has since changed or removed the name.
                let mut normalized = fields.clone();
                if normalized.os_family.is_none()
                    && normalized.os_name.is_some()
                    && let Some(old) = &old
                    && normalized.os_name == old.fields.os_name
                {
                    normalized.os_family = old.fields.os_family;
                }
                if old.as_ref().is_none_or(|old| old.fields != normalized) {
                    // Validate actual replacements against the current pack;
                    // do not carry the old family into a changed label.
                    let checked =
                        checked_classification(&fields.operator(), classifier.tables(self, txn)?)?;
                    normalized.os_family = checked.os_family;
                }
                let fields = normalized;
                let set_at = old
                    .as_ref()
                    .filter(|old| old.fields == fields)
                    .map_or(now, |old| old.set_at);
                Some(DaiFingerprintLabel {
                    fields,
                    memo: memo.to_owned(),
                    set_at,
                })
            } else {
                None
            };
            if old == new {
                return Ok(());
            }
            self.lock_customer(txn, customer)?;
            if let Some(new) = &new {
                Self::put_row(txn, &self.fingerprint_labels, &prefix, new)?;
            } else {
                Self::delete_row(txn, &self.fingerprint_labels, &prefix)?;
            }
            if old.as_ref().map(|l| &l.fields) != new.as_ref().map(|l| &l.fields) {
                let mut edits = DeviceEdits::default();
                for (index, _) in Self::scan(&self.unknown_fingerprint_devices, txn, &prefix)? {
                    if let (_, _, Some(device)) = decode(&index)?
                        && let Some(edit) = edits.get(self, txn, customer, device)?
                    {
                        edit.mark_inputs_changed();
                    }
                }
                edits.flush(
                    self,
                    txn,
                    customer,
                    ChangeSource::Operator,
                    now,
                    &classifier,
                )?;
            }
            // Device flush already recalculated dates for all affected rows.
            // Only a label-only row can still need removing here.
            if new.is_none()
                && Self::scan(&self.unknown_fingerprint_devices, txn, &prefix)?.is_empty()
            {
                Self::delete_row(txn, &self.unknown_fingerprints, &prefix)?;
            }
            Ok(())
        })
    }

    pub(crate) fn unknown_fingerprint_list(
        &self,
        customer: u32,
        kind: Option<DaiFingerprintKind>,
        labelled: Option<bool>,
        request: &DaiPageRequest<DaiFingerprintPageKey>,
    ) -> Result<(Option<PackVersion>, DaiPage<DaiUnknownFingerprint>)> {
        let packs = self.packs.context("classification packs are unavailable")?;
        let (snapshot, tables) = packs.snapshot_with_tables(self.db);
        #[cfg(test)]
        run_after_read_snapshot_hook(self.db);
        let matcher = Matcher::new(tables);
        let mut rows = Vec::new();
        for (prefix, bytes) in Self::scan(
            &self.unknown_fingerprints,
            &snapshot,
            &customer_key(customer),
        )? {
            let (row_kind, hash, _) = decode(&prefix)?;
            if kind.is_some_and(|kind| kind != row_kind) {
                continue;
            }
            let label = Self::value_in::<DaiFingerprintLabel>(
                &snapshot,
                &self.fingerprint_labels,
                &prefix,
            )?;
            if labelled.is_some_and(|labelled| labelled != label.is_some()) {
                continue;
            }
            let stored: FingerprintRow = super::super::deserialize(&bytes)?;
            let devices = Self::scan(&self.unknown_fingerprint_devices, &snapshot, &prefix)?.len();
            let fingerprint: serde_json::Value =
                serde_json::from_str(&stored.value).context("decoding stored fingerprint")?;
            let matched_by_pack = matcher.fingerprint_value_matches(&fingerprint);
            rows.push((
                (Reverse(devices), row_kind, hash.clone()),
                DaiUnknownFingerprint {
                    kind: row_kind,
                    fingerprint_hash: hash,
                    fingerprint,
                    devices,
                    first_seen: date(stored.first_seen)?,
                    last_seen: date(stored.last_seen)?,
                    label,
                    matched_by_pack,
                },
            ));
        }
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok((matcher.tables().version(), page(rows, request)))
    }
}
