//! What was inferred about a device and what an operator set on it, as they
//! are stored and read.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    DaiConfidence, DaiDeviceRole, DaiDeviceType, DaiInferenceOrigin, DaiInputKind, DaiOsFamily,
    PackVersion,
};

/// The classification of a device: the type, OS and vendor an operator set on
/// it or, where none is set, what an endpoint on it reports of its host or
/// else what is inferred from its observations with the applied classification
/// pack.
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
/// and an empty text matches no rule. `Service`, `DhcpServer` and `Role`
/// participate as described below.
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
/// # Roles and type fallback
///
/// Each applied `roles.jsonl` rule yields its role only when every condition
/// holds across the whole device. `all_services` requires every listed port
/// and protocol, `any_service` at least one; only services without the removed
/// flag count (TCP is 6, UDP is 17). `any_mdns_service` requires an exact whole
/// advertised service name, without stripping `.local`. `dhcp_server` equals
/// the device flag: whether the device was seen as a DHCP server, until
/// retention ends that with the customer's history. `dhcp_vendor_class`
/// matches any nonempty option 60, read as UTF-8 or lowercase hex. An empty
/// condition list never holds. Conditions may be met by different rows,
/// without a time window.
///
/// Roles appear once in vocabulary order, with origin `Pack`, their highest
/// matching rule grade (never raised for multiple input kinds), and evidence
/// from all matching rules. Equal evidence is kept once, at most 16 entries,
/// ordered by rule grade descending, input kind, rule id, then observed value,
/// cut at 1,024 bytes. Service evidence is `port/proto`, mDNS evidence the
/// advertised name, DHCP server evidence `true` or `false`, and vendor class evidence the
/// matching text. Operator-added roles replace these with origin
/// `DeviceOperator`, no grade and no evidence; removed roles never appear.
/// Without an applied pack only added and self-reported roles appear.
///
/// Only a type with no operator value and no pack candidate is filled from
/// roles. Domain controller, DNS server and DHCP server yield `Server`;
/// printer yields `Printer`; `iot_candidate` and shared IP owner yield no type.
/// Each yielding rule contributes a candidate capped at `Medium`; an added
/// role contributes one at `Medium` without a rule id. Evidence has kind
/// `Role` and the role name. A self-reported type prevents it, like one an
/// operator set. One resulting type takes the highest grade and
/// origin `Pack`, including for an added role. Both types cause conflict
/// regardless of grade. The same order and limit of 16 apply, with absent
/// rule ids first. Any existing pack candidate, including a low-grade one
/// or a conflict, prevents fallback.
///
/// # What an operator set
///
/// The device's [`DaiOperatorClassification`] comes before the candidates. A
/// field it sets has the set value, with origin `DeviceOperator` and neither
/// grade, evidence nor conflict candidates, whatever the pack yields and even
/// with no pack applied. The type and the vendor are each set or chosen on
/// their own. The OS fields it leaves open are chosen as above, in the same
/// order, so under a set family only the names of that family count, and
/// under a set name only the versions of rules that yielded that name. With
/// no candidate left such a field is empty.
///
/// Fingerprint labels form another operator layer after the device override
/// and before the self-report and the pack. Type and vendor each use the first label setting the
/// field; OS uses one label only, when the override sets neither family nor
/// name. Labels are ordered DHCP before SYN, later set time, then smaller
/// hash. Their values have origin `FingerprintOperator`, without grade,
/// evidence or conflict candidates. Open OS fields use the self-report and pack
/// candidates of the selected family and name; operator layers never mix OS values.
/// A labelled type also takes precedence over a type inferred from roles.
///
/// # The self-report
///
/// Between what an operator set, on the device or on a fingerprint, and the
/// pack comes what an endpoint on the device reports of its host. It is taken
/// from its os and hardware tables, never from its software or port table, and
/// only as long as a table is *usable*: confirmed within the last 30 days and
/// later than the time until which the key of the endpoint last counted as
/// duplicated. Turning the kind `HostState` off does not end it before the 30
/// days are over.
///
/// The *self-report* is that of the endpoint whose usable os table was
/// confirmed last, of several at the same time the one with the smallest id.
/// Without a usable os table there is none. It gives
///
/// - the OS family of the endpoint's enrollment or, if there is no enrollment
///   or it names neither Windows nor Linux, that of the endpoint's status
///   reports;
/// - the OS name and version by the row of `host_os.jsonl` that matches its os
///   table ([`PackHostOsRule`](crate::PackHostOsRule));
/// - for a Windows endpoint the type by its `domain_role`: `Server` for
///   `server`, `member_server` and `domain_controller`, `Workstation` for
///   `workstation` and `member_workstation`;
/// - for a Windows endpoint with the `domain_role` `domain_controller` the role
///   of that name;
/// - the vendor by the row of `host_vendor.jsonl` that equals the vendor text
///   of its hardware table, if that is usable.
///
/// A text no row matches gives no value. Without an applied pack, or with one
/// of format 2, the family, the type and the role are still given.
///
/// The order holds for each field on its own: a field neither an operator set
/// nor the self-report gives is chosen from the candidates. A self-reported
/// value has the origin `SelfReport` and the grade `High`, and neither evidence
/// nor conflict candidates, whatever the pack yields. The OS is still chosen in
/// the order family, name, version, and a self-reported name counts only if the
/// chosen family is the self-reported one, a self-reported version only if the
/// chosen name is. So below a self-reported name without a version a version of
/// the pack counts, if a rule yields it with that name.
///
/// The roles are those of the self-report and of the pack together. One that
/// both give has the origin `SelfReport`. The roles an operator adds and
/// removes apply to all.
///
/// [`self_report`](Self::self_report) says which endpoint's self-report was
/// used, even if values an operator set hide all of it.
///
/// **A limit:** a device with several endpoints, such as a PC with two
/// operating systems, takes over the values of the one confirmed last whenever
/// it is computed, and can report a change of the OS each time.
///
/// The same inputs, pack, labels, self-report and operator's classification
/// always give the same classification, apart from
/// [`computed_at`](Self::computed_at).
///
/// # When it is computed
///
/// It is computed again, from all the inputs and in the same transaction,
/// when a DHCP fingerprint of one of the device's MAC identifiers, an
/// observed attribute, a software string or a service is added to the device
/// or deleted by retention, when a service's removed flag or the device's
/// DHCP server flag changes, when a MAC identifier is attached to the device
/// or leaves it, when the operator's classification of the device changes,
/// when a fingerprint label's classification fields change, and
/// when the device survives a merge or is either side of a split. An
/// observation that only widens the seen times of rows computes nothing. A
/// DHCP fingerprint of a MAC no device holds counts once one does.
///
/// A device is also computed again when an endpoint leaves it, when one that
/// has a stored os or hardware table is put on it, and after an os or hardware
/// table of one of its endpoints was stored or became usable, at the latest when
/// [`Store::process_dai_endpoints`](crate::Store::process_dai_endpoints)
/// processes the endpoint next. An endpoint without either table is no reason
/// when it is put on an existing device. Nor is the confirmation of a table that
/// was usable without a gap, even if it makes another endpoint the one
/// confirmed last; the next computation, whatever causes it, uses that endpoint.
/// A table confirmed more than 30 days after it was before, or for the first
/// time after the endpoint's key counted as duplicated, became usable again.
/// Nothing is stored when a table stops being usable, so a caller looks for such
/// devices once a day with
/// [`Store::dai_expired_self_reports`](crate::Store::dai_expired_self_reports)
/// and has them computed with
/// [`Store::recompute_dai_self_reports`](crate::Store::recompute_dai_self_reports).
///
/// Applying another classification pack, a rollback included, computes
/// nothing itself but starts a recompute of every device:
/// [`Store::recompute_dai_customer`](crate::Store::recompute_dai_customer),
/// called repeatedly, computes each device whose
/// [`pack_version`](Self::pack_version) is not the applied one. Until its
/// turn comes, or one of its inputs changes, a device keeps the
/// classification of the earlier pack. A result of a pack that is no longer
/// applied is never written after the apply that replaced the pack. With no
/// pack applied only operator values, types filled from added roles and what
/// the self-report gives without a pack remain.
///
/// # Version and change history
///
/// A change of the value, grade or origin of a field is a change of the
/// device: it is part of the one version step and change entry of the write
/// that caused it, under `classification.device_type`,
/// `classification.os_family`, `classification.os_name`,
/// `classification.os_version` or `classification.vendor`, with
/// `{ value, grade, origin }` as JSON, the grade being `null` for a value an
/// operator set, or `null` for no value, before and after. A change of only
/// the evidence, the conflict candidates, the pack version, the endpoint of the
/// self-report or the computation time is stored without a version step. Role value, grade or origin
/// changes are recorded under `classification.roles` as arrays of
/// `{ value, grade, origin }` in vocabulary order, or `null` for no roles,
/// in the same version step and entry. Role evidence alone changes no version.
/// Preview counts role value, grade and origin changes too.
///
/// So applying a pack can raise the versions of devices: the recompute gives
/// each device whose classification it changes one version step, and a write
/// that expects the version from before is then refused.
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
    /// The roles of the device, in vocabulary order.
    pub roles: Vec<DaiInferredRole>,
    /// The version of the pack the result was computed with; `None` if no
    /// pack was applied.
    pub pack_version: Option<PackVersion>,
    /// When it was computed, in nanoseconds since the UNIX epoch; `None` if
    /// it never was.
    pub computed_at: Option<i64>,
    /// The endpoint whose self-report was used, also if values an operator set
    /// hide all of it; `None` if there was none.
    pub self_report: Option<Uuid>,
}

/// The value of a field with its grade and origin.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiInferredValue<T> {
    pub value: T,
    /// How sure the pack's rules make the value, `High` for a self-reported
    /// one; `None` for a value an operator set.
    pub grade: Option<DaiConfidence>,
    pub origin: DaiInferenceOrigin,
}

/// What an operator set on a device: any of its type, the fields of its OS,
/// its vendor and its roles. Empty, as [`default`](Self::default) is, for a
/// device nothing is set on.
///
/// [`Store::set_dai_device_classification`](crate::Store::set_dai_device_classification)
/// writes it and [`DaiDeviceDetail`](crate::DaiDeviceDetail) holds it as it is
/// stored: with a set OS name, its family is set too, as the family the name
/// had in the pack applied when it was written. [`DaiDeviceClassification`]
/// says how it decides the device's classification.
///
/// A stored one is not checked again: a value a later pack lacks stays in
/// effect, and so does the family stored with a name. Applying a pack never
/// changes it.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiOperatorClassification {
    /// The type of the device.
    pub device_type: Option<DaiDeviceType>,
    /// The family of its operating system.
    pub os_family: Option<DaiOsFamily>,
    /// The name of its operating system.
    pub os_name: Option<String>,
    /// The version of its operating system; set only with a name.
    pub os_version: Option<String>,
    /// The vendor.
    pub vendor: Option<String>,
    /// The roles to add, replacing pack evidence and grade for these roles.
    pub add_roles: BTreeSet<DaiDeviceRole>,
    /// The roles to remove from those of the device.
    pub remove_roles: BTreeSet<DaiDeviceRole>,
}

impl DaiOperatorClassification {
    /// Takes over from `other`, that of a device merged into this one's, what
    /// this one leaves open.
    ///
    /// The type and the vendor are each taken on their own, the OS fields
    /// only all together, if none is set here, and the roles in union, a
    /// role one of the two adds and the other removes staying as it is here.
    pub(crate) fn absorb(&mut self, other: &Self) {
        self.device_type = self.device_type.or(other.device_type);
        if self.vendor.is_none() {
            self.vendor.clone_from(&other.vendor);
        }
        if self.os_family.is_none() && self.os_name.is_none() && self.os_version.is_none() {
            self.os_family = other.os_family;
            self.os_name.clone_from(&other.os_name);
            self.os_version.clone_from(&other.os_version);
        }
        let added = other.add_roles.difference(&self.remove_roles).copied();
        let added: Vec<_> = added.collect();
        let removed = other.remove_roles.difference(&self.add_roles).copied();
        let removed: Vec<_> = removed.collect();
        self.add_roles.extend(added);
        self.remove_roles.extend(removed);
    }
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
    /// The candidates that gave the value; none for a value an operator set or
    /// an endpoint reported.
    pub evidence: Vec<DaiInferenceEvidence>,
    /// The candidates of the values that share the highest grade, if the
    /// field is in conflict; otherwise empty. A value whose candidates are
    /// all past the limit is not listed. For a type filled from roles,
    /// candidates of both types are kept regardless of grade.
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

/// A role of a device.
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
    /// The roles with grade and origin, in vocabulary order.
    pub roles: Vec<DaiInferredValue<DaiDeviceRole>>,
}

/// One field of a [`DaiClassificationSummary`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiInferredSummary<T> {
    /// The value; `None` if the field is empty or in conflict.
    pub inferred: Option<DaiInferredValue<T>>,
    /// Whether the field has conflicting candidates, including different-grade
    /// candidates for a type filled from roles.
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

impl DaiDeviceClassification {
    pub(crate) fn role_values(&self) -> Vec<DaiInferredValue<DaiDeviceRole>> {
        self.roles
            .iter()
            .map(|role| DaiInferredValue {
                value: role.role,
                grade: role.grade,
                origin: role.origin,
            })
            .collect()
    }

    /// Returns whether the value, grade and origin of every field are those
    /// of `other`.
    pub(crate) fn has_values_of(&self, other: &Self) -> bool {
        self.device_type.inferred == other.device_type.inferred
            && self.os_family.inferred == other.os_family.inferred
            && self.os_name.inferred == other.os_name.inferred
            && self.os_version.inferred == other.os_version.inferred
            && self.vendor.inferred == other.vendor.inferred
            && self
                .roles
                .iter()
                .map(|r| (r.role, r.grade, r.origin))
                .eq(other.roles.iter().map(|r| (r.role, r.grade, r.origin)))
    }
}

impl<T> DaiInferredField<T> {
    /// Returns the field with the value an operator set on the device.
    pub(super) fn set_by_operator(value: T) -> Self {
        Self::without_evidence(value, None, DaiInferenceOrigin::DeviceOperator)
    }

    /// Returns the field with the value an endpoint on the device reported.
    pub(super) fn reported(value: T) -> Self {
        Self::without_evidence(
            value,
            Some(DaiConfidence::High),
            DaiInferenceOrigin::SelfReport,
        )
    }

    fn without_evidence(
        value: T,
        grade: Option<DaiConfidence>,
        origin: DaiInferenceOrigin,
    ) -> Self {
        Self {
            inferred: Some(DaiInferredValue {
                value,
                grade,
                origin,
            }),
            evidence: Vec::new(),
            conflict: Vec::new(),
        }
    }

    /// Returns the value, or `None` if the field is empty or in conflict.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        self.inferred.as_ref().map(|inferred| &inferred.value)
    }

    /// Returns whether the field has conflicting candidates.
    ///
    /// Role-derived `server` and `printer` type candidates conflict regardless
    /// of their relative grades.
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
        let roles = classification.role_values();
        Self {
            roles,
            device_type: classification.device_type.into(),
            os_family: classification.os_family.into(),
            os_name: classification.os_name.into(),
            os_version: classification.os_version.into(),
            vendor: classification.vendor.into(),
        }
    }
}
