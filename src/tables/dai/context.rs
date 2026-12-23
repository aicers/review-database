//! The operator context of a DAI device: its tags, owner, criticality and
//! memo, with the rules every writer of them shares, the two edits of them
//! and the list of a customer's tags.
//!
//! Tags, owners and memos are text customers write and may name people, so
//! no error here holds any of it.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use strum_macros::{Display, EnumString};
use uuid::Uuid;

use super::{
    Clock, Dai, DaiDeviceError, DaiImportRowError,
    classify::Classifier,
    device::{ChangeSource, DeviceEdit, DeviceEdits, DeviceRow},
};

/// The most tags a device has.
pub const DAI_DEVICE_MAX_TAGS: usize = 20;
/// The most Unicode characters a tag of a device has.
pub const DAI_TAG_MAX_CHARS: usize = 64;
/// The most Unicode characters the owner of a device has.
pub const DAI_OWNER_MAX_CHARS: usize = 128;
/// The most device ids one
/// [`Store::edit_dai_device_contexts`](crate::Store::edit_dai_device_contexts)
/// call takes.
pub const DAI_CONTEXT_EDIT_MAX_DEVICES: usize = 1_000;

/// How important a device is to the organization, as an operator set it.
///
/// Its text, the same through `Display`, `FromStr` and serde, is the
/// variant's name in lowercase. A device whose criticality is not set has no
/// value of this type; only
/// [`DaiDeviceFilter::criticalities`](crate::DaiDeviceFilter::criticalities)
/// treats it as [`Normal`](Self::Normal).
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Display,
    EnumString,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DaiCriticality {
    Critical,
    Normal,
    Low,
}

/// What a caller does with one value of a device.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DaiValueChange<T> {
    /// Leave the value as it is. In a merge: make no choice.
    #[default]
    Keep,
    /// Remove the value.
    Clear,
    /// Set the value. An empty one is the same as [`Clear`](Self::Clear).
    Set(T),
}

/// What a caller does with each value of the operator context of one device:
/// a direct edit, or the choices of a merge for its survivor.
///
/// Whitespace around a tag and the owner is removed first; a tag that is
/// then empty is ignored, and such an owner is none. Tags that differ only
/// in case, by Unicode case folding, are one, spelled as the first of them.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiDeviceContextEdit {
    /// The whole new set of tags: up to [`DAI_DEVICE_MAX_TAGS`] of up to
    /// [`DAI_TAG_MAX_CHARS`] characters each.
    pub tags: DaiValueChange<Vec<String>>,
    /// The owner, of up to [`DAI_OWNER_MAX_CHARS`] characters.
    pub owner: DaiValueChange<String>,
    pub criticality: DaiValueChange<DaiCriticality>,
    /// The memo, taken as given.
    pub memo: DaiValueChange<String>,
}

/// What a caller does with the operator context of several devices at once.
///
/// Whitespace and case are treated as in [`DaiDeviceContextEdit`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiBulkContextEdit {
    /// The tags to add. One a device has already keeps its spelling there.
    pub add_tags: Vec<String>,
    /// The tags to remove, in any case. One a device does not have is
    /// ignored for it.
    pub remove_tags: Vec<String>,
    pub owner: DaiValueChange<String>,
    pub criticality: DaiValueChange<DaiCriticality>,
}

/// A value of the operator context a merge cannot decide by itself.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DaiMergeValue {
    Owner,
    Criticality,
    Memo,
}

impl std::fmt::Display for DaiMergeValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Owner => "owner",
            Self::Criticality => "criticality",
            Self::Memo => "memo",
        })
    }
}

/// A tag the devices of a customer have.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceTag {
    /// The tag, in the spelling most of the devices use; of several equally
    /// used ones, the first in code point order.
    pub tag: String,
    /// The number of devices that have it, in any spelling.
    pub devices: usize,
}

/// A limit a given tag, set of tags or owner is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OverLimit {
    TagCount(usize),
    TagLength(usize),
    OwnerLength(usize),
}

impl From<OverLimit> for DaiDeviceError {
    fn from(over: OverLimit) -> Self {
        match over {
            OverLimit::TagCount(count) => Self::TooManyTags { count },
            OverLimit::TagLength(length) => Self::TagTooLong { length },
            OverLimit::OwnerLength(length) => Self::OwnerTooLong { length },
        }
    }
}

impl From<OverLimit> for DaiImportRowError {
    fn from(over: OverLimit) -> Self {
        match over {
            OverLimit::TagCount(count) => Self::TooManyTags { count },
            OverLimit::TagLength(length) => Self::TagTooLong { length },
            OverLimit::OwnerLength(length) => Self::OwnerTooLong { length },
        }
    }
}

/// Returns the key `text`, a tag or a name, is compared and ordered by: texts
/// that differ only in case, and no others, have the same key.
///
/// It tells the same texts apart as Unicode default case folding, which
/// lowercase alone does not: `Σ`, `σ` and the final `ς` are one letter, and
/// `ß` is `SS`. Going through uppercase brings the forms of a letter
/// together, and going character by character keeps a letter's place in the
/// word out of it.
pub(super) fn caseless_key(text: &str) -> String {
    // Unicode case folding keeps it apart from `i`, although both have the
    // uppercase `I`.
    const DOTLESS_I: char = '\u{131}';

    let mut key = String::with_capacity(text.len());
    for c in text.chars() {
        if c == DOTLESS_I {
            key.push(c);
        } else {
            // Lowercase first, as `ẞ` is its own uppercase, unlike `ß`.
            key.extend(
                c.to_lowercase()
                    .flat_map(char::to_uppercase)
                    .flat_map(char::to_lowercase),
            );
        }
    }
    key
}

/// Tags by their [`caseless_key`], each with its spelling.
type TagSet = BTreeMap<String, String>;

/// Adds `tag` to `set`, unless that has it in some spelling.
fn add_tag(set: &mut TagSet, tag: &str) {
    set.entry(caseless_key(tag))
        .or_insert_with(|| tag.to_string());
}

/// Returns `given`, each trimmed, without the empty ones.
fn trimmed_tags(given: &[String]) -> impl Iterator<Item = &str> {
    given
        .iter()
        .map(|tag| tag.trim())
        .filter(|tag| !tag.is_empty())
}

/// Returns the tags `given` names, each within the length limit.
fn checked_tags(given: &[String]) -> Result<TagSet, OverLimit> {
    let mut set = TagSet::new();
    for tag in trimmed_tags(given) {
        let length = tag.chars().count();
        if length > DAI_TAG_MAX_CHARS {
            return Err(OverLimit::TagLength(length));
        }
        add_tag(&mut set, tag);
    }
    Ok(set)
}

/// Returns the change to the whole set of tags `set`.
fn tags_change(set: TagSet) -> Result<DaiValueChange<Vec<String>>, OverLimit> {
    match set.len() {
        0 => Ok(DaiValueChange::Clear),
        count if count > DAI_DEVICE_MAX_TAGS => Err(OverLimit::TagCount(count)),
        _ => Ok(DaiValueChange::Set(set.into_values().collect())),
    }
}

/// Returns the change `given` makes to an owner, trimmed and within the
/// limit.
fn checked_owner(given: &DaiValueChange<String>) -> Result<DaiValueChange<String>, OverLimit> {
    let DaiValueChange::Set(owner) = given else {
        return Ok(given.clone());
    };
    let owner = owner.trim();
    let length = owner.chars().count();
    if length > DAI_OWNER_MAX_CHARS {
        return Err(OverLimit::OwnerLength(length));
    }
    Ok(if owner.is_empty() {
        DaiValueChange::Clear
    } else {
        DaiValueChange::Set(owner.to_string())
    })
}

/// Returns `given` in the form it is stored in: whitespace removed, the tags
/// each once in the order they are stored in, and a value that is then empty
/// cleared.
pub(super) fn checked_context(
    given: &DaiDeviceContextEdit,
) -> Result<DaiDeviceContextEdit, OverLimit> {
    Ok(DaiDeviceContextEdit {
        tags: match &given.tags {
            DaiValueChange::Set(tags) => tags_change(checked_tags(tags)?)?,
            other => other.clone(),
        },
        owner: checked_owner(&given.owner)?,
        criticality: given.criticality,
        memo: match &given.memo {
            DaiValueChange::Set(memo) if memo.is_empty() => DaiValueChange::Clear,
            other => other.clone(),
        },
    })
}

/// Returns what a merge does with one value of its survivor: `choice` if one
/// is made, else the value the devices having one, `values`, agree on. If
/// they differ, `name` is added to `differing`.
fn merged_value<'a, T: Clone + PartialEq + 'a>(
    choice: &DaiValueChange<T>,
    mut values: impl Iterator<Item = &'a T>,
    name: DaiMergeValue,
    differing: &mut Vec<DaiMergeValue>,
) -> DaiValueChange<T> {
    if *choice != DaiValueChange::Keep {
        return choice.clone();
    }
    let Some(first) = values.next() else {
        return DaiValueChange::Keep;
    };
    if values.any(|value| value != first) {
        differing.push(name);
    }
    DaiValueChange::Set(first.clone())
}

/// Returns the context the survivor of a merge of the devices `rows`, the
/// survivor first and the others in the order given, is left with, by the
/// checked `choices`.
///
/// # Errors
///
/// Returns an error naming every value the devices differ in with no choice
/// made, or if the tags of all devices, with no choice made, are over the
/// limit.
pub(super) fn merged_context(
    rows: &[&DeviceRow],
    choices: &DaiDeviceContextEdit,
) -> Result<DaiDeviceContextEdit, DaiDeviceError> {
    let mut differing = Vec::new();
    let owner = merged_value(
        &choices.owner,
        rows.iter().filter_map(|row| row.owner.as_ref()),
        DaiMergeValue::Owner,
        &mut differing,
    );
    let criticality = merged_value(
        &choices.criticality,
        rows.iter().filter_map(|row| row.criticality.as_ref()),
        DaiMergeValue::Criticality,
        &mut differing,
    );
    let memo = merged_value(
        &choices.memo,
        rows.iter()
            .map(|row| &row.memo)
            .filter(|memo| !memo.is_empty()),
        DaiMergeValue::Memo,
        &mut differing,
    );
    if !differing.is_empty() {
        return Err(DaiDeviceError::MergeChoiceNeeded { values: differing });
    }
    let tags = if choices.tags == DaiValueChange::Keep {
        let mut union = TagSet::new();
        for tag in rows.iter().flat_map(|row| &row.tags) {
            add_tag(&mut union, tag);
        }
        tags_change(union)?
    } else {
        choices.tags.clone()
    };
    Ok(DaiDeviceContextEdit {
        tags,
        owner,
        criticality,
        memo,
    })
}

impl DeviceEdit {
    /// Makes the change `context`, a checked one, to the operator context.
    pub(super) fn change_context(&mut self, context: &DaiDeviceContextEdit) -> Result<()> {
        match &context.tags {
            DaiValueChange::Keep => {}
            DaiValueChange::Clear => self.set_tags(Vec::new())?,
            DaiValueChange::Set(tags) => self.set_tags(tags.clone())?,
        }
        match &context.owner {
            DaiValueChange::Keep => {}
            DaiValueChange::Clear => self.set_owner(None),
            DaiValueChange::Set(owner) => self.set_owner(Some(owner)),
        }
        match context.criticality {
            DaiValueChange::Keep => {}
            DaiValueChange::Clear => self.set_criticality(None)?,
            DaiValueChange::Set(criticality) => self.set_criticality(Some(criticality))?,
        }
        match &context.memo {
            DaiValueChange::Keep => {}
            DaiValueChange::Clear => self.set_memo(""),
            DaiValueChange::Set(memo) => self.set_memo(memo),
        }
        Ok(())
    }

    /// Removes the whole operator context.
    pub(super) fn clear_context(&mut self) -> Result<()> {
        self.change_context(&DaiDeviceContextEdit {
            tags: DaiValueChange::Clear,
            owner: DaiValueChange::Clear,
            criticality: DaiValueChange::Clear,
            memo: DaiValueChange::Clear,
        })
    }
}

impl Dai<'_> {
    /// Makes the change `given` to the operator context of `device`, whose
    /// version the caller takes for `expected_version`, at the time `clock`
    /// gives, as
    /// [`Store::set_dai_device_context`](crate::Store::set_dai_device_context)
    /// describes, and returns the device's version afterwards.
    pub(crate) fn set_device_context(
        &self,
        customer: u32,
        device: Uuid,
        expected_version: u64,
        given: &DaiDeviceContextEdit,
        clock: &dyn Clock,
    ) -> Result<u64> {
        self.write_operation(|txn| {
            let now = clock.now()?;
            let current = self
                .resolve_device(txn, customer, device)?
                .ok_or(DaiDeviceError::UnknownDevice { device })?;
            let mut edits = DeviceEdits::default();
            let edit = edits.existing(self, txn, customer, current)?;
            let version = edit.row.version;
            if version != expected_version {
                return Err(DaiDeviceError::StaleDeviceVersion { stored: version }.into());
            }
            let context = checked_context(given).map_err(DaiDeviceError::from)?;
            edit.change_context(&context)?;
            if !edit.has_field_changes() {
                return Ok(version);
            }
            edits.flush(
                self,
                txn,
                customer,
                ChangeSource::Operator,
                now,
                &Classifier::new(now),
            )?;
            Ok(version.wrapping_add(1))
        })
    }

    /// Makes the change `given` to the operator context of each of `devices`
    /// at the time `clock` gives, as
    /// [`Store::edit_dai_device_contexts`](crate::Store::edit_dai_device_contexts)
    /// describes.
    pub(crate) fn edit_device_contexts(
        &self,
        customer: u32,
        devices: &[Uuid],
        given: &DaiBulkContextEdit,
        clock: &dyn Clock,
    ) -> Result<()> {
        if devices.len() > DAI_CONTEXT_EDIT_MAX_DEVICES {
            return Err(DaiDeviceError::TooManyContextDevices {
                count: devices.len(),
            }
            .into());
        }
        let add = checked_tags(&given.add_tags).map_err(DaiDeviceError::from)?;
        let remove = checked_tags(&given.remove_tags).map_err(DaiDeviceError::from)?;
        let others = DaiDeviceContextEdit {
            owner: checked_owner(&given.owner).map_err(DaiDeviceError::from)?,
            criticality: given.criticality,
            ..DaiDeviceContextEdit::default()
        };
        if add.keys().any(|tag| remove.contains_key(tag)) {
            return Err(DaiDeviceError::TagAddedAndRemoved.into());
        }
        self.write_operation(|txn| {
            let now = clock.now()?;
            let mut edits = DeviceEdits::default();
            let mut seen = BTreeSet::new();
            let mut unknown = Vec::new();
            let mut over_tag_limit = Vec::new();
            for &id in devices.iter().filter(|id| seen.insert(**id)) {
                let Some(device) = self.resolve_device(txn, customer, id)? else {
                    unknown.push(id);
                    continue;
                };
                // Making the change a second time, for another id of the same
                // device, changes nothing.
                let edit = edits.existing(self, txn, customer, device)?;
                let mut tags = TagSet::new();
                for tag in edit.row.tags.iter().chain(add.values()) {
                    add_tag(&mut tags, tag);
                }
                tags.retain(|tag, _| !remove.contains_key(tag));
                if tags.len() > DAI_DEVICE_MAX_TAGS {
                    over_tag_limit.push(id);
                }
                edit.set_tags(tags.into_values().collect())?;
                edit.change_context(&others)?;
            }
            if !unknown.is_empty() {
                return Err(DaiDeviceError::UnknownDevices {
                    devices: unknown,
                    over_tag_limit,
                }
                .into());
            }
            if !over_tag_limit.is_empty() {
                return Err(DaiDeviceError::DevicesOverTagLimit {
                    devices: over_tag_limit,
                }
                .into());
            }
            edits.flush(
                self,
                txn,
                customer,
                ChangeSource::Operator,
                now,
                &Classifier::new(now),
            )
        })
    }

    /// Returns the tags the customer's devices have, as
    /// [`Store::dai_device_tags`](crate::Store::dai_device_tags) describes.
    pub(crate) fn device_tags(&self, customer: u32) -> Result<Vec<DaiDeviceTag>> {
        let snapshot = self.db.snapshot();
        // By the tag ignoring case, the number of devices of each spelling.
        let mut tags: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for (_, row) in self.devices_in(&snapshot, customer)? {
            for tag in row.tags {
                *tags
                    .entry(caseless_key(&tag))
                    .or_default()
                    .entry(tag)
                    .or_default() += 1;
            }
        }
        Ok(tags
            .into_values()
            .filter_map(|spellings| {
                let devices = spellings.values().sum();
                // The last of equal ones is kept, which is the first in order.
                let (tag, _) = spellings
                    .into_iter()
                    .rev()
                    .max_by_key(|(_, count)| *count)?;
                Some(DaiDeviceTag { tag, devices })
            })
            .collect())
    }
}

/// The part of [`DaiDeviceFilter`](crate::DaiDeviceFilter) on the operator
/// context, ready to compare.
pub(super) struct ContextFilter<'f> {
    tags: Option<BTreeSet<String>>,
    criticalities: Option<&'f [DaiCriticality]>,
    owner: String,
    without_owner: Option<bool>,
}

impl<'f> ContextFilter<'f> {
    pub(super) fn new(filter: &'f crate::DaiDeviceFilter) -> Self {
        Self {
            tags: filter
                .tags
                .as_ref()
                .map(|tags| trimmed_tags(tags).map(caseless_key).collect()),
            criticalities: filter.criticalities.as_deref(),
            owner: filter
                .owner
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            without_owner: filter.without_owner,
        }
    }

    /// Returns whether the device of `row` matches.
    pub(super) fn matches(&self, row: &DeviceRow) -> bool {
        let owner = row.owner.as_deref();
        self.tags
            .as_ref()
            .is_none_or(|tags| row.tags.iter().any(|tag| tags.contains(&caseless_key(tag))))
            && self.criticalities.is_none_or(|criticalities| {
                criticalities.contains(&row.criticality.unwrap_or(DaiCriticality::Normal))
            })
            && (self.owner.is_empty()
                || owner.is_some_and(|owner| owner.to_lowercase().contains(&self.owner)))
            && self
                .without_owner
                .is_none_or(|without| without == owner.is_none())
    }
}
