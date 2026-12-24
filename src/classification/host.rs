//! What an endpoint reports of its host, translated into the values of a
//! device's classification with the two files of a pack that are about it.
//!
//! No error message or log line here holds a text of a host.

use std::{cmp::Reverse, collections::HashMap};

use review_protocol::types::{DaiHostHardwareRow, DaiHostOsRow};
use uuid::Uuid;

use super::{
    ClassificationPack, ClassificationTables, DaiDeviceRole, DaiDeviceType, DaiOsFamily,
    PackHostOsRule, pack::comparable, tables::CompiledRules,
};

/// The values an endpoint gives its device by what it reports of its host, the
/// *self-report*.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SelfReport {
    pub(crate) endpoint: Uuid,
    pub(super) os_family: Option<DaiOsFamily>,
    pub(super) os_name: Option<String>,
    /// A version of `os_name`.
    pub(super) os_version: Option<String>,
    pub(super) device_type: Option<DaiDeviceType>,
    pub(super) role: Option<DaiDeviceRole>,
    pub(super) vendor: Option<String>,
}

impl SelfReport {
    /// Returns the self-report of `endpoint`, whose OS is of `family`, from the
    /// rows of its os and hardware tables that are usable.
    ///
    /// The names come from the rows `tables` has for them. A text that no row
    /// matches gives no value, as does an OS of an unknown family. The type and
    /// the role need no pack.
    pub(crate) fn new(
        tables: &ClassificationTables,
        endpoint: Uuid,
        family: Option<DaiOsFamily>,
        os: Option<&DaiHostOsRow>,
        hardware: Option<&DaiHostHardwareRow>,
    ) -> Self {
        let rules = tables.rules.as_ref();
        let (os_name, os_version) = rules
            .zip(family)
            .zip(os)
            .and_then(|((rules, family), os)| {
                let row = rules.host_os(family, os)?;
                Some((row.os_name.clone(), tables.host_os_version(row, os)))
            })
            .unzip();
        let domain_role = os
            .filter(|_| family == Some(DaiOsFamily::Windows))
            .and_then(|os| os.domain_role.as_deref());
        Self {
            endpoint,
            os_family: family,
            os_name,
            os_version: os_version.flatten(),
            device_type: match domain_role {
                Some("server" | "member_server" | "domain_controller") => {
                    Some(DaiDeviceType::Server)
                }
                Some("workstation" | "member_workstation") => Some(DaiDeviceType::Workstation),
                _ => None,
            },
            role: (domain_role == Some("domain_controller"))
                .then_some(DaiDeviceRole::DomainController),
            vendor: rules
                .zip(hardware.and_then(|row| row.vendor.as_deref()))
                .and_then(|(rules, vendor)| rules.host_vendor(vendor))
                .map(ToOwned::to_owned),
        }
    }
}

/// The rows of `host_vendor.jsonl` and `host_os.jsonl` of a pack in the form
/// they are compared in.
pub(super) struct HostIndex {
    /// The index of the row of each vendor text.
    vendors: HashMap<String, usize>,
    /// The rows on operating systems, the one that goes first of several that
    /// match first.
    os: Vec<OsRow>,
}

/// A row of `host_os.jsonl` in the form it is compared in.
struct OsRow {
    /// Its index in the file.
    index: usize,
    name: String,
    editions: Option<Vec<String>>,
}

impl HostIndex {
    pub(super) fn new(pack: &ClassificationPack) -> Self {
        let vendors = pack.host_vendor.iter().enumerate();
        let mut os: Vec<(bool, OsRow)> = pack
            .host_os
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let editions = row.editions.as_ref();
                let compared = OsRow {
                    index,
                    name: comparable(&row.name),
                    editions: editions
                        .map(|editions| editions.iter().map(|text| comparable(text)).collect()),
                };
                (row.build.is_some(), compared)
            })
            .collect();
        // Rows equal in all three match no host both: they differ in the
        // family, the build, the name or the editions.
        os.sort_unstable_by_key(|(has_build, row)| {
            (
                Reverse(row.editions.is_some()),
                Reverse(row.name.len()),
                Reverse(*has_build),
            )
        });
        Self {
            vendors: vendors
                .map(|(index, row)| (comparable(&row.r#match), index))
                .collect(),
            os: os.into_iter().map(|(_, row)| row).collect(),
        }
    }
}

impl CompiledRules {
    /// Returns the vendor the text `reported` of a hardware table stands for.
    fn host_vendor(&self, reported: &str) -> Option<&str> {
        let index = self.index.host.vendors.get(&comparable(reported))?;
        Some(&self.pack.host_vendor.get(*index)?.vendor)
    }

    /// Returns the row of `host_os.jsonl` for a host of `family` whose os table
    /// has the row `os`.
    fn host_os(&self, family: DaiOsFamily, os: &DaiHostOsRow) -> Option<&PackHostOsRule> {
        let name = comparable(os.name.as_deref()?);
        let build = os.build.as_deref().and_then(build_number);
        let edition = os.edition.as_deref().map(comparable);
        self.index.host.os.iter().find_map(|compared| {
            let row = self.pack.host_os.get(compared.index)?;
            let is_name = if family == DaiOsFamily::Windows {
                name.starts_with(compared.name.as_str())
            } else {
                name == compared.name
            };
            let matches = row.os_family == family
                && is_name
                && (row.build.is_none() || row.build == build)
                && compared.editions.as_ref().is_none_or(|editions| {
                    edition
                        .as_ref()
                        .is_some_and(|edition| editions.contains(edition))
                });
            matches.then_some(row)
        })
    }
}

impl ClassificationTables {
    /// Returns the OS version `row`, which matches the row `os` of an os table,
    /// gives: that of the row or, for one with `version_parts`, the first parts
    /// of the reported one as the pack writes that, if it defines it.
    fn host_os_version(&self, row: &PackHostOsRule, os: &DaiHostOsRow) -> Option<String> {
        let Some(parts) = row.version_parts else {
            return row.os_version.clone();
        };
        let version = comparable(os.version.as_deref()?);
        let end = usize::try_from(parts)
            .ok()
            .and_then(|parts| version.match_indices('.').nth(parts.checked_sub(1)?))
            .map_or(version.len(), |(end, _)| end);
        let version = version.get(..end)?;
        self.os_names()
            .iter()
            .find(|known| known.name == row.os_name)?
            .versions
            .iter()
            .find(|known| comparable(known) == version)
            .cloned()
    }
}

/// Returns the number before the first dot of the build a host reports.
fn build_number(build: &str) -> Option<u32> {
    build.trim().split('.').next()?.parse().ok()
}
