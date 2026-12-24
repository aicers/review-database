//! The stored classifications of devices: when a device is computed, what
//! from, and what keeps the result that of all its inputs. Computing every
//! device again after an apply is in [`recompute`](super::recompute).
//!
//! A change of an input marks the device's edit (see
//! [`DeviceEdit::mark_inputs_changed`]), and
//! [`DeviceEdits::flush`](super::device::DeviceEdits::flush) computes every
//! marked device, so the result is part of the write that changed the input.
//!
//! # Concurrency
//!
//! The inputs are found by untracked scans. Two things make a transaction
//! that adds or deletes one conflict with a computation missing it:
//!
//! - Every computation reads the device's `dai device classification` row
//!   for update before it scans and writes it back, whatever the result, and
//!   the addition or deletion of an input computes the device too.
//! - A DHCP fingerprint whose MAC no device holds has no device to compute.
//!   A transaction adding or deleting one writes the MAC's identifier row
//!   back, or deletes its key if there is none; a transaction attaching the
//!   MAC to a device reads that row for update before it computes.
//!
//! What the endpoints of a device report of their hosts is no such input: a
//! table is stored without computing a device. See `self_report` for how a
//! computation missing one is found.

use std::cell::OnceCell;

use anyhow::{Context, Result};
use uuid::Uuid;

use super::{
    Dai, DaiRead, KeyReader, Txn,
    device::{
        DeviceRow, Identifier, IdentifierKind, SeenTimes, ServiceRow, decode_service_key,
        decode_software_key, device_key, device_prefix, identifier_key,
    },
    device_read::{side_from_number, source_from_number},
    observed::{AttributeRow, ObservedRow, fingerprint_prefix},
    self_report::ClassificationRow,
};
use crate::{
    EXCLUSIVE, Map,
    classification::{
        ClassificationTables, DaiClassificationSummary, DaiDeviceClassification, Matcher,
    },
};

/// What the computations of one transaction share: their time and the rule
/// tables, read once so that all of them use the same.
pub(crate) struct Classifier {
    now: i64,
    matcher: OnceCell<Matcher>,
}

impl Classifier {
    /// Creates the classifier of one attempt of a transaction, whose
    /// computations are made at `now`.
    pub(crate) fn new(now: i64) -> Self {
        Self {
            now,
            matcher: OnceCell::new(),
        }
    }

    pub(super) fn matcher(&self, dai: &Dai<'_>, txn: &Txn<'_>) -> Result<&Matcher> {
        if let Some(matcher) = self.matcher.get() {
            return Ok(matcher);
        }
        let packs = dai
            .packs
            .context("the DAI tables were opened without the classification packs")?;
        let tables = packs.tables_for(dai.db, txn)?;
        Ok(self.matcher.get_or_init(|| Matcher::new(tables)))
    }

    /// Returns the tables the computations within `txn` use: those of the
    /// pack applied when it commits.
    pub(super) fn tables(&self, dai: &Dai<'_>, txn: &Txn<'_>) -> Result<&ClassificationTables> {
        self.matcher(dai, txn).map(Matcher::tables)
    }
}

/// A table whose rows are inputs of a device and expire.
#[derive(Clone, Copy, Debug)]
pub(super) enum InputTable {
    Fingerprints,
    Attributes,
    Services,
    Software,
}

/// Whose inputs the rows of an [`InputTable`] under one key prefix are.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum InputOwner {
    Device(Uuid),
    /// The device that holds the MAC, if one does.
    Mac(String),
}

impl InputTable {
    pub(super) const ALL: [Self; 4] = [
        Self::Fingerprints,
        Self::Attributes,
        Self::Services,
        Self::Software,
    ];

    pub(super) fn map<'a, 'd>(self, dai: &'a Dai<'d>) -> &'a Map<'d> {
        match self {
            Self::Fingerprints => &dai.fingerprints,
            Self::Attributes => &dai.attributes,
            Self::Services => &dai.services,
            Self::Software => &dai.software,
        }
    }

    /// Returns the customer and the owner of the row under `key`.
    pub(super) fn owner(self, key: &[u8]) -> Result<(u32, InputOwner)> {
        let mut reader = KeyReader::new(key);
        let customer = reader.u32()?;
        let owner = match self {
            Self::Fingerprints => InputOwner::Mac(reader.str()?),
            Self::Attributes | Self::Services | Self::Software => {
                InputOwner::Device(reader.uuid()?)
            }
        };
        Ok((customer, owner))
    }

    /// Returns the last seen time of the row `value`.
    pub(super) fn last_seen(self, value: &[u8]) -> Result<i64> {
        use super::super::deserialize;
        Ok(match self {
            Self::Fingerprints => deserialize::<ObservedRow>(value)?.last_seen,
            Self::Attributes => deserialize::<AttributeRow>(value)?.observed.last_seen,
            Self::Services => deserialize::<ServiceRow>(value)?.last_seen,
            Self::Software => deserialize::<SeenTimes>(value)?.last_seen,
        })
    }
}

impl Dai<'_> {
    /// Returns the stored classification of `device`, read for update within
    /// `txn`, or `None` if it was never computed.
    pub(super) fn lock_classification(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<DaiDeviceClassification>> {
        Ok(self
            .lock_classification_row(txn, customer, device)?
            .map(|row| row.result))
    }

    /// Returns the stored row of the classification of `device`, read for
    /// update within `txn`, or `None` if it was never computed.
    pub(super) fn lock_classification_row(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<ClassificationRow>> {
        txn.get_for_update_cf(
            self.classifications.cf,
            device_key(customer, device),
            EXCLUSIVE,
        )
        .context("cannot read DAI tables")?
        .map(|value| ClassificationRow::decode(&value))
        .transpose()
    }

    /// Computes the classification of `device`, whose row is `row`, from the
    /// inputs `txn` sees, what an operator set on it and what its endpoints
    /// report.
    ///
    /// The caller has read the stored classification for update and writes
    /// the result back, even an equal one. It has rebuilt fingerprint memberships
    /// for every device computed or deleted by the transaction.
    pub(super) fn classify(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        row: &DeviceRow,
        classifier: &Classifier,
    ) -> Result<ClassificationRow> {
        let matcher = classifier.matcher(self, txn)?;
        self.rebuild_software_products(txn, customer, device, matcher)?;
        self.classify_with(matcher, txn, customer, device, row, classifier.now)
    }

    /// Returns the classification `matcher` gives `device`, whose row is
    /// `row`, from the inputs `reader` sees, as computed at `now`, with the
    /// host state tables it saw.
    pub(super) fn classify_with(
        &self,
        matcher: &Matcher,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
        row: &DeviceRow,
        now: i64,
    ) -> Result<ClassificationRow> {
        let mut inputs = matcher.inputs();
        inputs.set_dhcp_server(row.was_dhcp_server);
        if matcher.has_rules() {
            for id in &row.identifiers {
                if id.kind != IdentifierKind::Mac {
                    continue;
                }
                inputs.add_mac(&id.value);
                let prefix = fingerprint_prefix(customer, &id.value);
                for (_, value) in Self::scan(&self.fingerprints, reader, &prefix)? {
                    let stored: ObservedRow = super::super::deserialize(&value)?;
                    inputs.add_body(&stored.body);
                }
            }
            let prefix = device_prefix(customer, device);
            for (_, value) in Self::scan(&self.attributes, reader, &prefix)? {
                let stored: AttributeRow = super::super::deserialize(&value)?;
                inputs.add_body(&stored.observed.body);
            }
            for (key, value) in Self::scan(&self.services, reader, &prefix)? {
                let stored: ServiceRow = super::super::deserialize(&value)?;
                if !stored.removed {
                    let (_, port, proto) = decode_service_key(&key)?;
                    inputs.add_service(port, proto);
                }
            }
            for (key, _) in Self::scan(&self.software, reader, &prefix)? {
                let (_, side, source, text) = decode_software_key(&key)?;
                inputs.add_software(side_from_number(side)?, source_from_number(source)?, &text);
            }
        }
        let (set, origins) = self.fingerprint_operator_layers(reader, customer, device, row)?;
        // Without a pack too: some of what a host reports needs none.
        let state = self.state_tables(reader, customer, row, now)?;
        let report = self.self_report(reader, customer, &state, matcher.tables())?;
        let mut result = inputs.classify(&set, report.as_ref(), now);
        if origins.0
            && let Some(value) = &mut result.device_type.inferred
        {
            value.origin = crate::classification::DaiInferenceOrigin::FingerprintOperator;
        }
        if origins.1
            && let Some(value) = &mut result.vendor.inferred
        {
            value.origin = crate::classification::DaiInferenceOrigin::FingerprintOperator;
        }
        if origins.2 {
            if set.os_family.is_some()
                && let Some(value) = &mut result.os_family.inferred
            {
                value.origin = crate::classification::DaiInferenceOrigin::FingerprintOperator;
            }
            if set.os_name.is_some()
                && let Some(value) = &mut result.os_name.inferred
            {
                value.origin = crate::classification::DaiInferenceOrigin::FingerprintOperator;
            }
            if set.os_version.is_some()
                && let Some(value) = &mut result.os_version.inferred
            {
                value.origin = crate::classification::DaiInferenceOrigin::FingerprintOperator;
            }
        }
        set_shared_ip_owner(&mut result, self.owns_shared_ip(reader, customer, device)?);
        Ok(ClassificationRow {
            result,
            seen: state.into_seen(),
        })
    }

    /// Returns the device a DHCP fingerprint of `mac` that `txn` adds or
    /// deletes is an input of: the one holding the MAC, read for update.
    ///
    /// If none does, it writes the MAC's identifier row, so that a
    /// transaction attaching the MAC meanwhile conflicts.
    pub(super) fn fingerprint_holder(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        mac: &str,
    ) -> Result<Option<Uuid>> {
        let id = Identifier::mac(mac);
        if let Some(row) = self.identifier_in(txn, customer, &id)? {
            if row.device.is_none() {
                self.put_identifier(txn, customer, &id, &row)?;
            }
            Ok(row.device)
        } else {
            Self::delete_row(txn, &self.identifiers, &identifier_key(customer, &id))?;
            Ok(None)
        }
    }

    /// Returns the classification of `device` as `reader` holds it, empty if
    /// it was never computed.
    pub(super) fn classification_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        device: Uuid,
    ) -> Result<DaiDeviceClassification> {
        let stored = reader
            .value(&self.classifications, &device_key(customer, device))
            .context("cannot read DAI tables")?;
        Ok(stored
            .map(|value| ClassificationRow::decode(&value))
            .transpose()?
            .unwrap_or_default()
            .result)
    }

    /// Returns the values of [`classification_in`](Self::classification_in).
    pub(super) fn classification_summary(
        &self,
        reader: &super::Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<DaiClassificationSummary> {
        Ok(self.classification_in(reader, customer, device)?.into())
    }
}

/// Updates only the operator-owned shared-IP role, preserving all other
/// results.
pub(super) fn set_shared_ip_owner(result: &mut DaiDeviceClassification, owns: bool) {
    use crate::classification::{DaiDeviceRole, DaiInferenceOrigin, DaiInferredRole};

    result
        .roles
        .retain(|entry| entry.role != DaiDeviceRole::SharedIpOwner);
    if owns {
        result.roles.push(DaiInferredRole {
            role: DaiDeviceRole::SharedIpOwner,
            grade: None,
            origin: DaiInferenceOrigin::DeviceOperator,
            evidence: Vec::new(),
        });
        result.roles.sort_unstable_by_key(|entry| entry.role);
    }
}
