//! The compiled, in-memory form of the applied classification pack.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde::Deserialize;
use ua_parser::{Extractor, Regexes, device, os, user_agent};

use super::{
    ClassificationPack, ClassificationPackError, DaiOsFamily, PackEolRow, PackNormalizeKind,
    PackNormalizeRow, PackUaField, PackVersion,
    host::HostIndex,
    pack::{DHCP, DHCP_VENDOR_CLASS, MDNS, ROLES, SSDP, SSH, UA_REGEXES, invalid},
};

/// The lists of `ua/regexes.json` and the columns their rows may have: those
/// `ua-parser` reads.
const UA_LISTS: [(&str, &[&str]); 3] = [
    (
        "user_agent_parsers",
        &[
            "regex",
            "family_replacement",
            "v1_replacement",
            "v2_replacement",
            "v3_replacement",
            "v4_replacement",
        ],
    ),
    (
        "os_parsers",
        &[
            "regex",
            "os_replacement",
            "os_v1_replacement",
            "os_v2_replacement",
            "os_v3_replacement",
            "os_v4_replacement",
        ],
    ),
    (
        "device_parsers",
        &[
            "regex",
            "regex_flag",
            "device_replacement",
            "brand_replacement",
            "model_replacement",
        ],
    ),
];

/// The rules, the vocabulary and the end-of-support dates of the applied
/// classification pack, compiled and held in memory.
///
/// [`Store::classification_tables`](crate::Store::classification_tables)
/// returns them. One value is one pack throughout: it never changes, and a
/// reader holding it keeps it while another pack is applied. It is empty and
/// has no version when no pack is applied.
#[derive(Default)]
pub struct ClassificationTables {
    version: Option<PackVersion>,
    os_families: Vec<ClassificationOsFamily>,
    os_names: Vec<ClassificationOsName>,
    vendors: Vec<String>,
    products: Vec<ClassificationProduct>,
    /// `None` when no pack is applied.
    pub(super) rules: Option<CompiledRules>,
}

/// An OS family and its display name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassificationOsFamily {
    pub family: DaiOsFamily,
    pub display: String,
}

/// An OS name, its family and its versions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassificationOsName {
    pub name: String,
    pub family: DaiOsFamily,
    /// The versions of the OS, in the pack's order.
    pub versions: Vec<String>,
}

/// A product name and its display name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassificationProduct {
    pub name: String,
    /// The display name, if the pack gives one.
    pub display: Option<String>,
}

impl ClassificationTables {
    /// Compiles the tables of `pack`, which passed its checks when it was
    /// staged.
    pub(super) fn compile(pack: ClassificationPack) -> Result<Self, ClassificationPackError> {
        let regexes = PackRegexes::compile(&pack)?;
        let rows = &pack.normalize;
        Ok(Self {
            version: Some(pack.manifest.version),
            os_families: os_families(rows),
            os_names: os_names(rows),
            vendors: distinct(rows, PackNormalizeKind::Vendor)
                .map(|row| row.value.clone())
                .collect(),
            products: distinct(rows, PackNormalizeKind::Product)
                .map(|row| ClassificationProduct {
                    name: row.value.clone(),
                    display: row.display.clone(),
                })
                .collect(),
            rules: Some(CompiledRules {
                index: RuleIndex::new(&pack),
                pack,
                regexes,
            }),
        })
    }

    /// Returns the version of the pack the tables are of, or `None` if no
    /// pack is applied.
    #[must_use]
    pub fn version(&self) -> Option<PackVersion> {
        self.version
    }

    /// Returns the OS families with their display names, in the pack's
    /// order.
    #[must_use]
    pub fn os_families(&self) -> &[ClassificationOsFamily] {
        &self.os_families
    }

    /// Returns the OS names with their families and versions, in the pack's
    /// order.
    #[must_use]
    pub fn os_names(&self) -> &[ClassificationOsName] {
        &self.os_names
    }

    /// Returns the vendors, in the pack's order.
    #[must_use]
    pub fn vendors(&self) -> &[String] {
        &self.vendors
    }

    /// Returns the product names with their display names, in the pack's
    /// order.
    #[must_use]
    pub fn products(&self) -> &[ClassificationProduct] {
        &self.products
    }

    /// Returns the row of `eol.jsonl` with the end-of-support date of the OS
    /// `os_name` in `os_version`, or `None` if no row applies or no pack is
    /// applied.
    ///
    /// The row of that name and version is preferred. If there is none, or
    /// no version is given, it is the row of the name that covers every
    /// version, whose `os_version` is `None`. Both texts are compared
    /// exactly.
    #[must_use]
    pub fn os_eol(&self, os_name: &str, os_version: Option<&str>) -> Option<&PackEolRow> {
        let rules = self.rules.as_ref()?;
        let rows = rules.index.eol.get(os_name)?;
        let row_of = |version: Option<&str>| {
            rows.iter()
                .filter_map(|index| rules.pack.eol.get(*index))
                .find(|row| row.os_version.as_deref() == version)
        };
        os_version
            .and_then(|version| row_of(Some(version)))
            .or_else(|| row_of(None))
    }

    /// Returns whether a pack is applied that has end-of-support rows.
    pub(crate) fn has_eol_rows(&self) -> bool {
        self.rules
            .as_ref()
            .is_some_and(|rules| !rules.pack.eol.is_empty())
    }
}

/// Returns the rows of `kind`, the first one of each value.
fn distinct(
    rows: &[PackNormalizeRow],
    kind: PackNormalizeKind,
) -> impl Iterator<Item = &PackNormalizeRow> {
    let mut seen = HashSet::new();
    rows.iter()
        .filter(move |row| row.kind == kind && seen.insert(row.value.as_str()))
}

fn os_families(rows: &[PackNormalizeRow]) -> Vec<ClassificationOsFamily> {
    distinct(rows, PackNormalizeKind::OsFamily)
        .filter_map(|row| {
            Some(ClassificationOsFamily {
                family: row.value.parse().ok()?,
                display: row.display.clone()?,
            })
        })
        .collect()
}

fn os_names(rows: &[PackNormalizeRow]) -> Vec<ClassificationOsName> {
    let mut versions: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut seen = HashSet::new();
    for row in rows {
        if row.kind == PackNormalizeKind::OsVersion
            && let Some(os_name) = row.os_name.as_deref()
            && seen.insert((os_name, row.value.as_str()))
        {
            versions.entry(os_name).or_default().push(&row.value);
        }
    }
    distinct(rows, PackNormalizeKind::OsName)
        .filter_map(|row| {
            Some(ClassificationOsName {
                name: row.value.clone(),
                family: row.family?,
                versions: versions
                    .remove(row.value.as_str())
                    .unwrap_or_default()
                    .into_iter()
                    .map(ToOwned::to_owned)
                    .collect(),
            })
        })
        .collect()
}

/// The rules of a pack with their compiled regexes.
pub(super) struct CompiledRules {
    pub(super) pack: ClassificationPack,
    pub(super) regexes: PackRegexes,
    pub(super) index: RuleIndex,
}

/// The rules a value is looked up in, by that value: the indexes of the rows
/// in their file, so that matching an input does not read every rule.
pub(super) struct RuleIndex {
    /// The rows of `oui.jsonl` by prefix.
    pub(super) oui: HashMap<String, Vec<usize>>,
    /// The rows of `dhcp.jsonl` by parameter request list.
    pub(super) dhcp: HashMap<Vec<u8>, Vec<usize>>,
    /// The rows of `ua_map.jsonl` that name an OS family, by that family.
    pub(super) ua_os: HashMap<String, Vec<usize>>,
    /// The rows of `ua_map.jsonl` that name a device family, by that family.
    pub(super) ua_device: HashMap<String, Vec<usize>>,
    /// The OS family of each OS name.
    pub(super) os_families: HashMap<String, DaiOsFamily>,
    /// The rows of `eol.jsonl` by OS name.
    eol: HashMap<String, Vec<usize>>,
    /// The rows of `host_vendor.jsonl` and `host_os.jsonl`.
    pub(super) host: HostIndex,
}

impl RuleIndex {
    fn new(pack: &ClassificationPack) -> Self {
        fn by<K: Eq + std::hash::Hash>(
            keys: impl Iterator<Item = Option<K>>,
        ) -> HashMap<K, Vec<usize>> {
            let mut index: HashMap<K, Vec<usize>> = HashMap::new();
            for (row, key) in keys.enumerate() {
                if let Some(key) = key {
                    index.entry(key).or_default().push(row);
                }
            }
            index
        }
        let ua = |field| {
            by(pack
                .ua_map
                .iter()
                .map(move |rule| (rule.field == field).then(|| rule.family.clone())))
        };
        Self {
            oui: by(pack.oui.iter().map(|rule| Some(rule.prefix.clone()))),
            dhcp: by(pack
                .dhcp
                .iter()
                .map(|rule| Some(rule.param_req_list.clone()))),
            ua_os: ua(PackUaField::Os),
            ua_device: ua(PackUaField::Device),
            os_families: pack
                .normalize
                .iter()
                .filter(|row| row.kind == PackNormalizeKind::OsName)
                .filter_map(|row| Some((row.value.clone(), row.family?)))
                .collect(),
            eol: by(pack.eol.iter().map(|row| Some(row.os_name.clone()))),
            host: HostIndex::new(pack),
        }
    }
}

/// The compiled regexes of a pack.
///
/// Each list is parallel to the rows of its file: the entry at an index is
/// the regex of the row at that index, `None` if the row has none. Every
/// regex is compiled alone, with the default settings, so a pack is never
/// refused for the size its regexes have together.
pub(super) struct PackRegexes {
    pub(super) dhcp_class_id: Vec<Option<Regex>>,
    pub(super) dhcp_vendor_class: Vec<Option<Regex>>,
    pub(super) mdns: Vec<Option<Regex>>,
    pub(super) ssh: Vec<Option<Regex>>,
    pub(super) ssdp: Vec<Option<Regex>>,
    pub(super) role_dhcp_vendor_class: Vec<Option<Regex>>,
    pub(super) user_agent: Extractor<'static>,
}

impl PackRegexes {
    pub(super) fn compile(pack: &ClassificationPack) -> Result<Self, ClassificationPackError> {
        let ssh = compile_rows(SSH, &pack.ssh, |r| (&r.id, Some(&r.pattern)))?;
        for (rule, regex) in pack.ssh.iter().zip(&ssh) {
            // The groups include group 0, the whole match.
            let groups = regex.as_ref().map_or(0, Regex::captures_len);
            if let Some(group) = rule.version_group
                && usize::try_from(group).map_or(true, |group| group >= groups)
            {
                return Err(invalid(
                    SSH,
                    Some(&rule.id),
                    format!("version_group is {group}, which the pattern does not have"),
                ));
            }
        }
        Ok(Self {
            dhcp_class_id: compile_rows(DHCP, &pack.dhcp, |r| (&r.id, r.class_id.as_deref()))?,
            dhcp_vendor_class: compile_rows(DHCP_VENDOR_CLASS, &pack.dhcp_vendor_class, |r| {
                (&r.id, Some(&r.pattern))
            })?,
            mdns: compile_rows(MDNS, &pack.mdns, |r| (&r.id, r.pattern.as_deref()))?,
            ssh,
            ssdp: compile_rows(SSDP, &pack.ssdp, |r| (&r.id, Some(&r.pattern)))?,
            role_dhcp_vendor_class: compile_rows(ROLES, &pack.roles, |r| {
                (&r.id, r.dhcp_vendor_class.as_deref())
            })?,
            user_agent: user_agent_extractor(&pack.ua_regexes)?,
        })
    }
}

/// Compiles the regex of each row of `file`, `regex` returning a row's id
/// and its regex.
fn compile_rows<R>(
    file: &'static str,
    rows: &[R],
    regex: fn(&R) -> (&str, Option<&str>),
) -> Result<Vec<Option<Regex>>, ClassificationPackError> {
    rows.iter()
        .map(|row| {
            let (id, pattern) = regex(row);
            pattern
                .map(|pattern| {
                    Regex::new(pattern).map_err(|e| invalid(file, Some(id), e.to_string()))
                })
                .transpose()
        })
        .collect()
}

/// Checks that no row of `ua/regexes.json` has an unknown column, which
/// `ua-parser` would ignore.
fn check_ua_columns(regexes: &serde_json::Value) -> Result<(), ClassificationPackError> {
    for (list, columns) in UA_LISTS {
        let rows = regexes.get(list).and_then(serde_json::Value::as_array);
        for row in rows.into_iter().flatten().filter_map(|row| row.as_object()) {
            if let Some(column) = row.keys().find(|key| !columns.contains(&key.as_str())) {
                return Err(invalid(
                    UA_REGEXES,
                    row.get("regex").and_then(serde_json::Value::as_str),
                    format!("unknown field `{column}` in {list}"),
                ));
            }
        }
    }
    Ok(())
}

/// Builds the `ua-parser` extractor of the content of `ua/regexes.json`.
fn user_agent_extractor(
    regexes: &serde_json::Value,
) -> Result<Extractor<'static>, ClassificationPackError> {
    /// Adds `parser`, whose regex is `regex`, to `builder`.
    fn push<B, P, E: std::fmt::Display>(
        builder: B,
        parser: P,
        regex: &str,
        push: fn(B, P) -> Result<B, E>,
    ) -> Result<B, ClassificationPackError> {
        push(builder, parser).map_err(|e| invalid(UA_REGEXES, Some(regex), e.to_string()))
    }

    check_ua_columns(regexes)?;
    let regexes: Regexes<'static> =
        Regexes::deserialize(regexes).map_err(|e| invalid(UA_REGEXES, None, e.to_string()))?;
    let mut ua = user_agent::Builder::new();
    for parser in regexes.user_agent_parsers {
        let regex = parser.regex.clone();
        ua = push(ua, parser, &regex, user_agent::Builder::push)?;
    }
    let mut os = os::Builder::new();
    for parser in regexes.os_parsers {
        let regex = parser.regex.clone();
        os = push(os, parser, &regex, os::Builder::push)?;
    }
    let mut dev = device::Builder::new();
    for parser in regexes.device_parsers {
        let regex = parser.regex.clone();
        dev = push(dev, parser, &regex, device::Builder::push)?;
    }
    let built = |e: ua_parser::BuildError| invalid(UA_REGEXES, None, e.to_string());
    Ok(Extractor {
        ua: ua.build().map_err(built)?,
        os: os.build().map_err(built)?,
        dev: dev.build().map_err(built)?,
    })
}
