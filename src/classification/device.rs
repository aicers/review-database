//! What was inferred about a device, as it is stored and read.

use serde::{Deserialize, Serialize};

use super::{
    DaiConfidence, DaiDeviceRole, DaiDeviceType, DaiInferenceOrigin, DaiInputKind, DaiOsFamily,
    PackVersion,
};

/// The classification of a device: the type, OS and vendor inferred from its
/// observations with the applied classification pack.
///
/// It is stored apart from the observations, which it never changes, and is
/// empty, as [`default`](Self::default) is, for a device never computed.
///
/// # Inputs
///
/// The inputs are every row the device has when it is computed, however old.
/// Each [`DaiInputKind`] is matched against one file of the pack:
///
/// - `Oui`: the device's MAC identifiers, except locally administered ones
///   (bit `0x02` of the first byte). The longest matching prefix wins and
///   yields the vendor.
/// - `Dhcp`: the DHCP fingerprints of the MAC identifiers. Option 55 must
///   equal the rule's list, order included, and each optional condition the
///   rule has must hold: its regex matches option 60, the client id type and
///   the architecture list (order included) are equal, and the TTL equals
///   the raised TTL. A condition on a value the fingerprint lacks does not
///   hold.
/// - `DhcpVendorClass`: option 60 of the same fingerprints, as text if it is
///   valid UTF-8, else as lowercase hexadecimal; an empty one is absent.
/// - `Mdns`: the mDNS attributes. The rule's service is one of those
///   advertised, the value of a TXT entry with the rule's key matches its
///   regex, or both for a rule with both.
/// - `Syn`: the TCP SYN attributes. The raised TTL, the don't-fragment flag,
///   the window and the options (order included) are equal, and so are the
///   window scale and the MSS where the rule has them.
/// - `Ssdp`: the `SERVER` header of the SSDP attributes.
/// - `UserAgent`: the client-side HTTP user agents, matched by the OS or the
///   device family `ua-parser` extracts with the pack's regexes. The grade
///   of such a rule counts as `Medium` at most.
/// - `SshBanner`: the SSH banners of both sides, without their leading
///   `SSH-<version>-`. A rule with only a product yields nothing here.
///
/// The *raised TTL* is the smallest of 64, 128 and 255 that is not below the
/// observed TTL. A regex matches anywhere in the text unless it is anchored,
/// and an empty text matches no rule. The remaining kinds yield nothing yet.
///
/// # Choosing a value
///
/// Every rule that matches a row yields one *candidate* for each field of
/// its result, with the rule's grade, the input kind, the rule id and the
/// observed value; candidates equal in all of these count as one. A result
/// with an OS name but no family also yields the family the pack gives the
/// name. Then, for each field:
///
/// 1. Each value takes the highest grade among its candidates, raised one
///    step if they come from two or more input kinds.
/// 2. The value with the highest grade is the field's, with that grade and
///    origin `Pack`. If two or more values share the highest grade, the
///    field is in conflict: it has no value and lists the candidates of
///    those values instead.
/// 3. Without a candidate the field is empty.
///
/// The OS is chosen in the order family, name, version. Only names of the
/// chosen family and versions of rules that yielded the chosen name count,
/// the others being left out before the steps above. Without a chosen family
/// there is no name, and without a chosen name no version.
///
/// The same inputs and pack always give the same classification, apart from
/// [`computed_at`](Self::computed_at).
///
/// # When it is computed
///
/// It is computed again, from all the inputs and in the same transaction,
/// when a DHCP fingerprint of one of the device's MAC identifiers, an
/// observed attribute, a software string or a service is added to the device
/// or deleted by retention, when a service's removed flag or the device's
/// DHCP server flag changes, when a MAC identifier is attached to the device
/// or leaves it, and when the device survives a merge or is either side of a
/// split. An observation that only widens the seen times of rows computes
/// nothing. A DHCP fingerprint of a MAC no device holds counts once one
/// does.
///
/// Applying another classification pack computes nothing: a device keeps its
/// classification, with the [`pack_version`](Self::pack_version) it came
/// from, until one of its inputs changes. A result of a pack that is no
/// longer applied is never written after the apply that replaced the pack.
/// With no pack applied a computation leaves every field empty.
///
/// # Version and change history
///
/// A change of the value, grade or origin of a field is a change of the
/// device: it is part of the one version step and change entry of the write
/// that caused it, under `classification.device_type`,
/// `classification.os_family`, `classification.os_name`,
/// `classification.os_version` or `classification.vendor`, with
/// `{ value, grade, origin }` as JSON, or `null` for no value, before and
/// after. A change of only the evidence, the conflict candidates, the pack
/// version or the computation time is stored without a version step.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiDeviceClassification {
    /// The type of the device.
    pub device_type: DaiInferredField<DaiDeviceType>,
    /// The family of its operating system.
    pub os_family: DaiInferredField<DaiOsFamily>,
    /// The name of its operating system.
    pub os_name: DaiInferredField<String>,
    /// The version of its operating system.
    pub os_version: DaiInferredField<String>,
    /// The vendor.
    pub vendor: DaiInferredField<String>,
    /// The roles of the device. No role is inferred yet, so it is empty.
    pub roles: Vec<DaiInferredRole>,
    /// The version of the pack the result was computed with; `None` if no
    /// pack was applied.
    pub pack_version: Option<PackVersion>,
    /// When it was computed, in nanoseconds since the UNIX epoch; `None` if
    /// it never was.
    pub computed_at: Option<i64>,
}

/// An inferred value with its grade and origin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiInferredValue<T> {
    pub value: T,
    pub grade: DaiConfidence,
    pub origin: DaiInferenceOrigin,
}

/// One field of a [`DaiDeviceClassification`] with what it rests on.
///
/// Both lists hold at most 16 entries, the first of their order: the
/// candidate's own grade, highest first, then the input kind, the rule id
/// and the observed value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiInferredField<T> {
    /// The value; `None` if the field is empty or in conflict.
    pub inferred: Option<DaiInferredValue<T>>,
    /// The candidates that gave the value.
    pub evidence: Vec<DaiInferenceEvidence>,
    /// The candidates of the values that share the highest grade, if the
    /// field is in conflict; otherwise empty. A value whose candidates are
    /// all past the limit is not listed.
    pub conflict: Vec<DaiConflictCandidate<T>>,
}

/// What a value was inferred from.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiInferenceEvidence {
    /// The kind of the input.
    pub input: DaiInputKind,
    /// The id of the pack's rule that matched it, if a rule did.
    pub rule_id: Option<String>,
    /// The observed value as readable text, cut at 1,024 bytes.
    pub observed: String,
}

/// A candidate of a field in conflict.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiConflictCandidate<T> {
    pub value: T,
    /// The candidate's own grade.
    pub grade: DaiConfidence,
    pub evidence: DaiInferenceEvidence,
}

/// A role inferred for a device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiInferredRole {
    pub role: DaiDeviceRole,
    pub grade: Option<DaiConfidence>,
    pub origin: DaiInferenceOrigin,
    pub evidence: Vec<DaiInferenceEvidence>,
}

/// The values of a [`DaiDeviceClassification`] without what they rest on.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiClassificationSummary {
    /// The type of the device.
    pub device_type: DaiInferredSummary<DaiDeviceType>,
    /// The family of its operating system.
    pub os_family: DaiInferredSummary<DaiOsFamily>,
    /// The name of its operating system.
    pub os_name: DaiInferredSummary<String>,
    /// The version of its operating system.
    pub os_version: DaiInferredSummary<String>,
    /// The vendor.
    pub vendor: DaiInferredSummary<String>,
}

/// One field of a [`DaiClassificationSummary`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiInferredSummary<T> {
    /// The value; `None` if the field is empty or in conflict.
    pub inferred: Option<DaiInferredValue<T>>,
    /// Whether two or more values share the highest grade.
    pub in_conflict: bool,
}

// Derived, the next two would ask for `T: Default`.

impl<T> Default for DaiInferredField<T> {
    fn default() -> Self {
        Self {
            inferred: None,
            evidence: Vec::new(),
            conflict: Vec::new(),
        }
    }
}

impl<T> Default for DaiInferredSummary<T> {
    fn default() -> Self {
        Self {
            inferred: None,
            in_conflict: false,
        }
    }
}

impl<T> DaiInferredField<T> {
    /// Returns the value, or `None` if the field is empty or in conflict.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        self.inferred.as_ref().map(|inferred| &inferred.value)
    }

    /// Returns whether two or more values share the highest grade.
    #[must_use]
    pub fn in_conflict(&self) -> bool {
        !self.conflict.is_empty()
    }
}

impl<T> DaiInferredSummary<T> {
    /// Returns the value, or `None` if the field is empty or in conflict.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        self.inferred.as_ref().map(|inferred| &inferred.value)
    }
}

impl<T> From<DaiInferredField<T>> for DaiInferredSummary<T> {
    fn from(field: DaiInferredField<T>) -> Self {
        Self {
            in_conflict: field.in_conflict(),
            inferred: field.inferred,
        }
    }
}

impl From<DaiDeviceClassification> for DaiClassificationSummary {
    fn from(classification: DaiDeviceClassification) -> Self {
        Self {
            device_type: classification.device_type.into(),
            os_family: classification.os_family.into(),
            os_name: classification.os_name.into(),
            os_version: classification.os_version.into(),
            vendor: classification.vendor.into(),
        }
    }
}
