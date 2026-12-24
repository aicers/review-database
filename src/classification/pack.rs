//! The content of a classification pack, its parsing and its checks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};

use jiff::{Timestamp, civil::Date};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error as _},
};

use super::{
    ClassificationPackError, DaiConfidence, DaiDeviceRole, DaiDeviceType, DaiOsFamily, PackVersion,
    tables::PackRegexes,
};

/// The pack formats this crate takes, oldest first.
const FORMATS: [u32; 2] = [2, HOST_FORMAT];
/// The format that added the two files on what hosts report of themselves.
const HOST_FORMAT: u32 = 3;

pub(super) const MANIFEST: &str = "manifest.json";
pub(super) const CHANGES: &str = "changes.json";
pub(super) const NOTICE: &str = "NOTICE";
pub(super) const OUI: &str = "oui.jsonl";
pub(super) const DHCP: &str = "dhcp.jsonl";
pub(super) const DHCP_VENDOR_CLASS: &str = "dhcp_vendor_class.jsonl";
pub(super) const MDNS: &str = "mdns.jsonl";
pub(super) const SYN: &str = "syn.jsonl";
pub(super) const SSH: &str = "ssh.jsonl";
pub(super) const SSDP: &str = "ssdp.jsonl";
pub(super) const UA_REGEXES: &str = "ua/regexes.json";
pub(super) const UA_MAP: &str = "ua_map.jsonl";
pub(super) const ROLES: &str = "roles.jsonl";
pub(super) const NORMALIZE: &str = "normalize.jsonl";
pub(super) const PRODUCTS: &str = "products.jsonl";
pub(super) const EOL: &str = "eol.jsonl";
pub(super) const HOST_VENDOR: &str = "host_vendor.jsonl";
pub(super) const HOST_OS: &str = "host_os.jsonl";

/// The prefix lengths an OUI rule may have, in bits, shortest first.
pub(super) const OUI_BITS: [u8; 3] = [24, 28, 36];
/// The initial TTLs a rule may name, lowest first.
pub(super) const INITIAL_TTLS: [u8; 3] = [64, 128, 255];

/// The content of a classification pack of format 2 or 3: every file of it.
///
/// Format 3 added `host_vendor.jsonl` and `host_os.jsonl`, which translate
/// the texts hosts report of themselves into the pack's names. A pack of
/// format 2 has neither, and both are empty here.
///
/// [`from_files`](Self::from_files) builds it from the unpacked files. Each
/// field can also be deserialized on its own from the pack's JSON, a
/// `.jsonl` file one row per line. [`check`](Self::check) tells whether the
/// content is that of a valid pack; staging a pack runs it.
///
/// An optional column that is absent is `None`. An optional condition of a
/// rule that is `None` is not compared.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClassificationPack {
    /// `manifest.json`.
    pub manifest: PackManifest,
    /// `changes.json`.
    pub changes: PackChanges,
    /// `NOTICE`.
    pub notice: String,
    /// `oui.jsonl`.
    pub oui: Vec<PackOuiRule>,
    /// `dhcp.jsonl`.
    pub dhcp: Vec<PackDhcpRule>,
    /// `dhcp_vendor_class.jsonl`.
    pub dhcp_vendor_class: Vec<PackPatternRule>,
    /// `mdns.jsonl`.
    pub mdns: Vec<PackMdnsRule>,
    /// `syn.jsonl`.
    pub syn: Vec<PackSynRule>,
    /// `ssh.jsonl`.
    pub ssh: Vec<PackSshRule>,
    /// `ssdp.jsonl`.
    pub ssdp: Vec<PackPatternRule>,
    /// `ua/regexes.json`: the `regexes.yaml` of uap-core as JSON.
    pub ua_regexes: serde_json::Value,
    /// `ua_map.jsonl`.
    pub ua_map: Vec<PackUaMapRule>,
    /// `roles.jsonl`.
    pub roles: Vec<PackRoleRule>,
    /// `normalize.jsonl`.
    pub normalize: Vec<PackNormalizeRow>,
    /// `products.jsonl`.
    pub products: Vec<PackProductRow>,
    /// `eol.jsonl`.
    pub eol: Vec<PackEolRow>,
    /// `host_vendor.jsonl`; empty for a pack of format 2.
    // A pack stored before format 3 was read has neither of these two.
    #[serde(default)]
    pub host_vendor: Vec<PackHostVendorRule>,
    /// `host_os.jsonl`; empty for a pack of format 2.
    #[serde(default)]
    pub host_os: Vec<PackHostOsRule>,
}

/// The `manifest.json` of a classification pack.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackManifest {
    /// The format of the pack; only 2 and 3 are supported.
    pub format: u32,
    pub version: PackVersion,
    pub built_at: Timestamp,
    /// The sources the rules were made from.
    pub sources: Vec<PackSource>,
    /// The SHA-256 of each file of the pack, by path. This crate does not
    /// compare them.
    pub files: BTreeMap<String, String>,
}

/// A source the rules of a classification pack were made from.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackSource {
    pub name: String,
    /// The source's own version text.
    pub version: String,
    pub license: String,
    pub url: String,
    pub files: Option<Vec<PackSourceFile>>,
}

/// A file of a [`PackSource`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackSourceFile {
    pub name: String,
    pub sha256: String,
}

/// The `changes.json` of a classification pack: what changed since the pack
/// published before it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackChanges {
    /// The version the changes are against, or `None` for the first pack.
    pub previous_version: Option<PackVersion>,
    pub rules: PackRuleChanges,
    pub sources: Vec<PackSourceChange>,
}

/// The ids of the rules a classification pack added, changed and removed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackRuleChanges {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
}

/// The change of the version of a source of a classification pack.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackSourceChange {
    pub name: String,
    /// The version before, or `None` if the source is new.
    pub from: Option<String>,
    /// The version after, or `None` if the source was removed.
    pub to: Option<String>,
}

/// What a rule tells about a device.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackResult {
    pub device_type: Option<DaiDeviceType>,
    pub os_family: Option<DaiOsFamily>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub vendor: Option<String>,
}

impl PackResult {
    fn is_empty(&self) -> bool {
        let Self {
            device_type,
            os_family,
            os_name,
            os_version,
            vendor,
        } = self;
        device_type.is_none()
            && os_family.is_none()
            && os_name.is_none()
            && os_version.is_none()
            && vendor.is_none()
    }
}

/// A row of `oui.jsonl`: the vendor of a MAC address prefix.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackOuiRule {
    pub id: String,
    /// The prefix in `bits / 4` lowercase hexadecimal digits.
    pub prefix: String,
    /// The length of the prefix: 24, 28 or 36.
    pub bits: u8,
    pub vendor: String,
    pub grade: DaiConfidence,
}

/// A row of `dhcp.jsonl`: a DHCP fingerprint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackDhcpRule {
    pub id: String,
    /// The parameter request list, in order.
    pub param_req_list: Vec<u8>,
    /// A regex on the vendor class identifier.
    pub class_id: Option<String>,
    pub client_id_type: Option<u8>,
    pub client_arch: Option<Vec<u16>>,
    /// The initial TTL: 64, 128 or 255.
    pub ip_ttl: Option<u8>,
    pub result: PackResult,
    pub grade: DaiConfidence,
}

/// A row of `dhcp_vendor_class.jsonl` or `ssdp.jsonl`: a regex on one text.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackPatternRule {
    pub id: String,
    /// The regex.
    pub pattern: String,
    pub result: PackResult,
    pub grade: DaiConfidence,
}

/// A row of `mdns.jsonl`: a service or a TXT record value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackMdnsRule {
    pub id: String,
    pub service: Option<String>,
    /// The TXT key whose value `pattern` is matched against.
    pub txt_key: Option<String>,
    /// A regex; required with `txt_key`.
    pub pattern: Option<String>,
    pub result: PackResult,
    pub grade: DaiConfidence,
}

/// A row of `syn.jsonl`: a TCP SYN fingerprint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackSynRule {
    pub id: String,
    /// The initial TTL: 64, 128 or 255.
    pub ttl: u8,
    /// Whether the don't-fragment flag is set.
    pub df: bool,
    pub window: u16,
    pub window_scale: Option<u8>,
    pub mss: Option<u16>,
    /// The TCP option kind numbers, in order.
    pub options: Vec<u8>,
    pub result: PackResult,
    pub grade: DaiConfidence,
}

/// A row of `ssh.jsonl`: a regex on an SSH banner, yielding a result, a
/// product or both.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackSshRule {
    pub id: String,
    /// The regex.
    pub pattern: String,
    pub result: Option<PackResult>,
    pub product: Option<String>,
    /// The number of the capture group of `pattern` holding the version of
    /// the product; only with `product`.
    pub version_group: Option<u32>,
    pub grade: DaiConfidence,
}

/// What a row of `ua_map.jsonl` compares its family with.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackUaField {
    /// The operating system family a user agent parses to.
    Os,
    /// The device family a user agent parses to.
    Device,
}

/// A row of `ua_map.jsonl`: what a family a user agent parses to, or one OS
/// version of it, stands for.
///
/// The row matches a user agent when `family` and each of `os_major` and
/// `os_minor` that is there match. Several rows may match one user agent,
/// each contributing its result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackUaMapRule {
    pub id: String,
    pub field: PackUaField,
    pub family: String,
    /// The major version of the operating system the same user agent parses
    /// to, compared as text; not empty, and only with [`PackUaField::Os`].
    /// `None` is not compared.
    pub os_major: Option<String>,
    /// The minor version of that operating system, compared as text; only
    /// with `os_major`. An empty one matches only an operating system
    /// without a minor version, while `None` is not compared.
    pub os_minor: Option<String>,
    pub result: PackResult,
    pub grade: DaiConfidence,
}

/// A row of `roles.jsonl`: the conditions a device with a role meets.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackRoleRule {
    pub id: String,
    /// The role; never [`DaiDeviceRole::SharedIpOwner`].
    pub role: DaiDeviceRole,
    pub all_services: Option<Vec<PackService>>,
    pub any_service: Option<Vec<PackService>>,
    pub any_mdns_service: Option<Vec<String>>,
    pub dhcp_server: Option<bool>,
    /// A regex on the DHCP vendor class.
    pub dhcp_vendor_class: Option<String>,
    pub grade: DaiConfidence,
}

impl PackRoleRule {
    /// Returns whether the rule has a condition. An empty list names
    /// nothing to look for, so it is none.
    fn has_condition(&self) -> bool {
        let any = |services: &Option<Vec<PackService>>| {
            services.as_ref().is_some_and(|list| !list.is_empty())
        };
        any(&self.all_services)
            || any(&self.any_service)
            || self
                .any_mdns_service
                .as_ref()
                .is_some_and(|list| !list.is_empty())
            || self.dhcp_server.is_some()
            || self.dhcp_vendor_class.is_some()
    }
}

/// A transport port a rule of `roles.jsonl` names.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackService {
    pub port: u16,
    pub proto: PackProtocol,
}

/// The transport protocol of a [`PackService`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackProtocol {
    Tcp,
    Udp,
}

/// The kind of value a row of `normalize.jsonl` defines.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackNormalizeKind {
    OsFamily,
    OsName,
    OsVersion,
    Vendor,
    Product,
}

/// A row of `normalize.jsonl`: a value the rules may yield.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackNormalizeRow {
    pub kind: PackNormalizeKind,
    pub value: String,
    /// The OS family of an OS name; required for one.
    pub family: Option<DaiOsFamily>,
    /// The OS name of an OS version; required for one.
    pub os_name: Option<String>,
    /// The display name; required for an OS family.
    pub display: Option<String>,
}

/// A row of `products.jsonl`: the product a name of a source stands for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackProductRow {
    pub source: String,
    pub name: String,
    pub product: String,
}

/// A row of `eol.jsonl`: the date an operating system, or one version of it,
/// stops getting security updates.
///
/// [`ClassificationTables::os_eol`](super::ClassificationTables::os_eol)
/// finds the row of an operating system.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackEolRow {
    /// The id of the row, which no rule of the pack has either.
    pub id: String,
    pub os_name: String,
    /// The version of the OS, or `None` if the row covers every version.
    pub os_version: Option<String>,
    /// The end-of-support date, written as `YYYY-MM-DD`.
    #[serde(deserialize_with = "deserialize_date")]
    pub eol: Date,
}

/// A row of `host_vendor.jsonl`: the vendor a text of the hardware table of a
/// host stands for.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackHostVendorRule {
    pub id: String,
    /// The whole vendor text a host reports, compared ignoring case and
    /// surrounding whitespace.
    pub r#match: String,
    pub vendor: String,
}

/// A row of `host_os.jsonl`: the operating system the os table of a host
/// stands for.
///
/// Every text is compared ignoring case and surrounding whitespace. An
/// optional column that is `None` is not compared, and a row with one the host
/// did not report does not match. Of several rows that match, one with
/// `editions` goes first, then the one with the longer `name`, then one with
/// `build`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackHostOsRule {
    pub id: String,
    /// The family of the endpoints the row is for:
    /// [`Windows`](DaiOsFamily::Windows) or [`Linux`](DaiOsFamily::Linux).
    pub os_family: DaiOsFamily,
    /// For Windows what the reported name starts with, for Linux the whole of
    /// it.
    pub name: String,
    /// The part of the reported build before its first dot; only for Windows.
    pub build: Option<u32>,
    /// The editions of which the host has one; only for Windows, and not
    /// empty.
    pub editions: Option<Vec<String>>,
    /// The number of dot-separated parts of the reported version, counted from
    /// the first, that make the OS version; only for Linux, and at least 1.
    /// Without it the row gives only the name, as it does if the pack does not
    /// define the version under `os_name`.
    pub version_parts: Option<u32>,
    pub os_name: String,
    /// The OS version; only for Windows.
    pub os_version: Option<String>,
}

/// Returns `text` in the form in which what a host reports is compared with a
/// pack: in lowercase and without surrounding whitespace.
pub(super) fn comparable(text: &str) -> String {
    text.trim().to_lowercase()
}

impl ClassificationPack {
    /// Builds a pack from its unpacked files, `file` returning the bytes of
    /// the file at a path in the pack, or `None` if the pack has none.
    ///
    /// Every file of the format must be there; a rule file and `eol.jsonl`
    /// may be empty. The two files format 3 added are not asked for in a pack
    /// of format 2. The format is read before anything else, so a pack of
    /// another format is told apart however its files look. The checks on
    /// values and between rows are [`check`](Self::check)'s.
    ///
    /// # Errors
    ///
    /// Returns [`ClassificationPackError::UnsupportedFormat`] if the
    /// manifest names a format other than 2 and 3, and
    /// [`ClassificationPackError::InvalidPack`] if a file is missing or does
    /// not parse, including a rule row of a `.jsonl` file or a row of
    /// `eol.jsonl` with an unknown column, and an `eol` that is not a
    /// calendar date written as `YYYY-MM-DD`. The rows of `ua/regexes.json`
    /// are left to [`check`](Self::check).
    pub fn from_files<'a>(
        mut file: impl FnMut(&str) -> Option<&'a [u8]>,
    ) -> Result<Self, ClassificationPackError> {
        #[derive(Deserialize)]
        struct Format {
            format: u32,
        }

        let mut read = |name| file(name).ok_or_else(|| invalid(name, None, "the file is missing"));

        let manifest = read(MANIFEST)?;
        let Format { format } = parse_json(MANIFEST, manifest)?;
        check_format(format)?;
        let (host_vendor, host_os) = if format >= HOST_FORMAT {
            (
                parse_rows(HOST_VENDOR, read(HOST_VENDOR)?)?,
                parse_rows(HOST_OS, read(HOST_OS)?)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        Ok(Self {
            manifest: parse_json(MANIFEST, manifest)?,
            changes: parse_json(CHANGES, read(CHANGES)?)?,
            notice: std::str::from_utf8(read(NOTICE)?)
                .map_err(|e| invalid(NOTICE, None, e.to_string()))?
                .to_owned(),
            oui: parse_rows(OUI, read(OUI)?)?,
            dhcp: parse_rows(DHCP, read(DHCP)?)?,
            dhcp_vendor_class: parse_rows(DHCP_VENDOR_CLASS, read(DHCP_VENDOR_CLASS)?)?,
            mdns: parse_rows(MDNS, read(MDNS)?)?,
            syn: parse_rows(SYN, read(SYN)?)?,
            ssh: parse_rows(SSH, read(SSH)?)?,
            ssdp: parse_rows(SSDP, read(SSDP)?)?,
            ua_regexes: parse_json(UA_REGEXES, read(UA_REGEXES)?)?,
            ua_map: parse_rows(UA_MAP, read(UA_MAP)?)?,
            roles: parse_rows(ROLES, read(ROLES)?)?,
            normalize: parse_rows(NORMALIZE, read(NORMALIZE)?)?,
            products: parse_rows(PRODUCTS, read(PRODUCTS)?)?,
            eol: parse_rows(EOL, read(EOL)?)?,
            host_vendor,
            host_os,
        })
    }

    /// Checks that this is the content of a valid pack.
    ///
    /// A valid pack
    ///
    /// - has format 2 or 3, and with format 2 no row of `host_vendor.jsonl` and
    ///   `host_os.jsonl`;
    /// - has a distinct id for every rule and every row of `eol.jsonl`, across
    ///   its files;
    /// - has every number in its range: the prefix of an OUI rule is
    ///   `bits / 4` lowercase hexadecimal digits with `bits` 24, 28 or 36,
    ///   an initial TTL is 64, 128 or 255, and `version_group` is the number
    ///   of a capture group of its pattern;
    /// - yields something from every rule: a `result` has a value, or the
    ///   rule of `ssh.jsonl` has a product;
    /// - has a service or a TXT key in every rule of `mdns.jsonl`, with a
    ///   pattern beside every TXT key;
    /// - has a condition in every rule of `roles.jsonl`, an empty list being
    ///   none, and no such rule for the role `shared_ip_owner`;
    /// - has a `version_group` only beside a product;
    /// - has an `os_major` that is not empty, and an `os_minor` only beside
    ///   an `os_major`, in the rules of `ua_map.jsonl`, and either only with
    ///   the field `os`;
    /// - has exactly one row per OS family in `normalize.jsonl`, with its
    ///   display name, the family of every OS name there, the same one if
    ///   the name is repeated, and the OS name of every OS version;
    /// - has a row in `normalize.jsonl` for every OS name, vendor and
    ///   product a rule or a row of `products.jsonl` yields; an OS family
    ///   beside an OS name is that name's, and an OS version comes with an
    ///   OS name and has a row under it;
    /// - has a row in `normalize.jsonl` for the OS name of every row of
    ///   `eol.jsonl`, and for its OS version, if any, under that name; no two
    ///   rows of `eol.jsonl` have the same name and version, or the same name
    ///   and no version;
    /// - has no blank `match` in `host_vendor.jsonl`, no two rows there with
    ///   the same one, and a row in `normalize.jsonl` for the vendor of each;
    /// - has in every row of `host_os.jsonl` the family Windows or Linux,
    ///   only columns that family takes ([`PackHostOsRule`]), a `name` and
    ///   `editions` that are not blank, `editions` that are not an empty list,
    ///   `version_parts` of at least 1, and an OS name of that family and an
    ///   OS version, if any, that have a row in `normalize.jsonl`; no two rows
    ///   there have the same family, name and build, or none, and either no
    ///   editions both or an edition in common. Texts are compared as those of
    ///   a host are;
    /// - has regexes that each compile with the default settings of the
    ///   `regex` crate, and a `ua/regexes.json` that has no unknown column in
    ///   a row and that a `ua-parser` extractor is built from.
    ///
    /// # Errors
    ///
    /// Returns [`ClassificationPackError::UnsupportedFormat`] if the format
    /// is not 2 or 3, and [`ClassificationPackError::InvalidPack`], naming the
    /// file and the id of the row or the value, if any other check fails.
    pub fn check(&self) -> Result<(), ClassificationPackError> {
        check_format(self.manifest.format)?;
        self.check_ids()?;
        let vocabulary = KnownValues::new(&self.normalize)?;
        self.check_rules(&vocabulary)?;
        for row in &self.products {
            vocabulary.check_product(PRODUCTS, &row.name, &row.product)?;
        }
        self.check_eol(&vocabulary)?;
        self.check_host_vendor(&vocabulary)?;
        self.check_host_os(&vocabulary)?;
        PackRegexes::compile(self).map(drop)
    }

    fn check_ids(&self) -> Result<(), ClassificationPackError> {
        fn ids<'a, R>(
            file: &'static str,
            rows: &'a [R],
            id: fn(&R) -> &str,
        ) -> impl Iterator<Item = (&'static str, &'a str)> {
            rows.iter().map(move |row| (file, id(row)))
        }

        let mut seen = HashMap::new();
        for (file, id) in ids(OUI, &self.oui, |r| &r.id)
            .chain(ids(DHCP, &self.dhcp, |r| &r.id))
            .chain(ids(DHCP_VENDOR_CLASS, &self.dhcp_vendor_class, |r| &r.id))
            .chain(ids(MDNS, &self.mdns, |r| &r.id))
            .chain(ids(SYN, &self.syn, |r| &r.id))
            .chain(ids(SSH, &self.ssh, |r| &r.id))
            .chain(ids(SSDP, &self.ssdp, |r| &r.id))
            .chain(ids(UA_MAP, &self.ua_map, |r| &r.id))
            .chain(ids(ROLES, &self.roles, |r| &r.id))
            .chain(ids(EOL, &self.eol, |r| &r.id))
            .chain(ids(HOST_VENDOR, &self.host_vendor, |r| &r.id))
            .chain(ids(HOST_OS, &self.host_os, |r| &r.id))
        {
            if let Some(other) = seen.insert(id, file) {
                return Err(invalid(
                    file,
                    Some(id),
                    format!("the id is already used in {other}"),
                ));
            }
        }
        Ok(())
    }

    fn check_rules(&self, vocabulary: &KnownValues<'_>) -> Result<(), ClassificationPackError> {
        for rule in &self.oui {
            check_oui(rule)?;
            vocabulary.check_vendor(OUI, &rule.id, &rule.vendor)?;
        }
        for rule in &self.dhcp {
            if let Some(ttl) = rule.ip_ttl {
                check_ttl(DHCP, &rule.id, "ip_ttl", ttl)?;
            }
            vocabulary.check_result(DHCP, &rule.id, &rule.result)?;
        }
        for rule in &self.dhcp_vendor_class {
            vocabulary.check_result(DHCP_VENDOR_CLASS, &rule.id, &rule.result)?;
        }
        for rule in &self.mdns {
            let fail = |reason| Err(invalid(MDNS, Some(&rule.id), reason));
            if rule.service.is_none() && rule.txt_key.is_none() {
                return fail("the rule has neither service nor txt_key");
            }
            if rule.txt_key.is_some() && rule.pattern.is_none() {
                return fail("the rule has txt_key without pattern");
            }
            vocabulary.check_result(MDNS, &rule.id, &rule.result)?;
        }
        for rule in &self.syn {
            check_ttl(SYN, &rule.id, "ttl", rule.ttl)?;
            vocabulary.check_result(SYN, &rule.id, &rule.result)?;
        }
        for rule in &self.ssh {
            let fail = |reason| Err(invalid(SSH, Some(&rule.id), reason));
            match (&rule.result, &rule.product) {
                (None, None) => return fail("the rule has neither result nor product"),
                // The product is what the rule yields.
                (Some(result), Some(_)) if result.is_empty() => {}
                (Some(result), _) => vocabulary.check_result(SSH, &rule.id, result)?,
                (None, Some(_)) => {}
            }
            if let Some(product) = &rule.product {
                vocabulary.check_product(SSH, &rule.id, product)?;
            } else if rule.version_group.is_some() {
                return fail("the rule has version_group without product");
            }
        }
        for rule in &self.ssdp {
            vocabulary.check_result(SSDP, &rule.id, &rule.result)?;
        }
        for rule in &self.ua_map {
            let fail = |reason| Err(invalid(UA_MAP, Some(&rule.id), reason));
            if rule.field != PackUaField::Os && (rule.os_major.is_some() || rule.os_minor.is_some())
            {
                return fail("the rule has os_major or os_minor with a field other than os");
            }
            if rule.os_major.as_deref() == Some("") {
                return fail("os_major is empty");
            }
            if rule.os_minor.is_some() && rule.os_major.is_none() {
                return fail("the rule has os_minor without os_major");
            }
            vocabulary.check_result(UA_MAP, &rule.id, &rule.result)?;
        }
        for rule in &self.roles {
            let fail = |reason| Err(invalid(ROLES, Some(&rule.id), reason));
            if rule.role == DaiDeviceRole::SharedIpOwner {
                return fail("no rule yields the role shared_ip_owner");
            }
            if !rule.has_condition() {
                return fail("the rule has no condition");
            }
        }
        Ok(())
    }

    fn check_eol(&self, vocabulary: &KnownValues<'_>) -> Result<(), ClassificationPackError> {
        let mut seen = HashSet::new();
        for row in &self.eol {
            let fail = |reason| Err(invalid(EOL, Some(&row.id), reason));
            // Not in a parsed row, but one built in memory with such a date
            // would be stored as a text that does not parse.
            if row.eol.year() < 0 {
                return fail("eol is not a date that is written as YYYY-MM-DD");
            }
            vocabulary.os_family(EOL, &row.id, &row.os_name)?;
            if let Some(version) = &row.os_version {
                vocabulary.check_os_version(EOL, &row.id, &row.os_name, version)?;
            }
            if !seen.insert((&row.os_name, &row.os_version)) {
                return fail("another row has the same os_name and os_version");
            }
        }
        Ok(())
    }

    /// Checks that the pack has the file `file`, with these `rows`, only if
    /// its format does.
    fn check_host_file<R>(
        &self,
        file: &'static str,
        rows: &[R],
    ) -> Result<(), ClassificationPackError> {
        if self.manifest.format < HOST_FORMAT && !rows.is_empty() {
            return Err(invalid(
                file,
                None,
                format!("a pack of format {} has no such file", self.manifest.format),
            ));
        }
        Ok(())
    }

    fn check_host_vendor(
        &self,
        vocabulary: &KnownValues<'_>,
    ) -> Result<(), ClassificationPackError> {
        self.check_host_file(HOST_VENDOR, &self.host_vendor)?;
        let mut seen = HashSet::new();
        for row in &self.host_vendor {
            let fail = |reason| Err(invalid(HOST_VENDOR, Some(&row.id), reason));
            let text = comparable(&row.r#match);
            if text.is_empty() {
                return fail("match is blank");
            }
            vocabulary.check_vendor(HOST_VENDOR, &row.id, &row.vendor)?;
            if !seen.insert(text) {
                return fail("another row has the same match");
            }
        }
        Ok(())
    }

    fn check_host_os(&self, vocabulary: &KnownValues<'_>) -> Result<(), ClassificationPackError> {
        self.check_host_file(HOST_OS, &self.host_os)?;
        // The editions of the rows so far that match the same hosts apart from
        // them; an empty set is a row without any.
        let mut seen: HashMap<_, Vec<BTreeSet<String>>> = HashMap::new();
        for row in &self.host_os {
            let fail = |reason| Err(invalid(HOST_OS, Some(&row.id), reason));
            check_host_os_columns(row)?;
            let family = vocabulary.os_family(HOST_OS, &row.id, &row.os_name)?;
            if family != row.os_family {
                return fail(format!(
                    "os_family is {}, but the family of OS name \"{}\" is {family}",
                    row.os_family, row.os_name
                ));
            }
            if let Some(version) = &row.os_version {
                vocabulary.check_os_version(HOST_OS, &row.id, &row.os_name, version)?;
            }
            let editions: BTreeSet<String> = row
                .editions
                .iter()
                .flatten()
                .map(|edition| comparable(edition))
                .collect();
            let same = seen
                .entry((row.os_family, comparable(&row.name), row.build))
                .or_default();
            if same.iter().any(|other| {
                (other.is_empty() && editions.is_empty()) || !other.is_disjoint(&editions)
            }) {
                return fail(
                    "another row has the same os_family, name and build, and no editions either \
                     or one of these"
                        .to_owned(),
                );
            }
            same.push(editions);
        }
        Ok(())
    }
}

/// Checks the columns of a row of `host_os.jsonl` on their own: that its
/// family is one of an endpoint and takes them, and that none is blank.
fn check_host_os_columns(row: &PackHostOsRule) -> Result<(), ClassificationPackError> {
    let fail = |reason: String| Err(invalid(HOST_OS, Some(&row.id), reason));
    let other_columns: &[(&str, bool)] = match row.os_family {
        DaiOsFamily::Windows => &[("version_parts", row.version_parts.is_some())],
        DaiOsFamily::Linux => &[
            ("build", row.build.is_some()),
            ("editions", row.editions.is_some()),
            ("os_version", row.os_version.is_some()),
        ],
        other => return fail(format!("os_family is {other}, not windows or linux")),
    };
    if let Some((column, _)) = other_columns.iter().find(|(_, is_there)| *is_there) {
        return fail(format!("a row of os_family {} has {column}", row.os_family));
    }
    if comparable(&row.name).is_empty() {
        return fail("name is blank".to_owned());
    }
    if let Some(editions) = &row.editions {
        if editions.is_empty() {
            return fail("editions is an empty list".to_owned());
        }
        if editions
            .iter()
            .any(|edition| comparable(edition).is_empty())
        {
            return fail("editions has a blank entry".to_owned());
        }
    }
    if row.version_parts == Some(0) {
        return fail("version_parts is 0".to_owned());
    }
    Ok(())
}

/// Returns the refusal of a pack for `reason`, found in `file` at the rule
/// or the value `subject`.
pub(super) fn invalid(
    file: &'static str,
    subject: Option<&str>,
    reason: impl Into<String>,
) -> ClassificationPackError {
    ClassificationPackError::InvalidPack {
        file,
        subject: subject.map(ToOwned::to_owned),
        reason: reason.into(),
    }
}

fn check_format(format: u32) -> Result<(), ClassificationPackError> {
    if FORMATS.contains(&format) {
        Ok(())
    } else {
        Err(ClassificationPackError::UnsupportedFormat { format })
    }
}

fn check_oui(rule: &PackOuiRule) -> Result<(), ClassificationPackError> {
    let fail = |reason| Err(invalid(OUI, Some(&rule.id), reason));
    if !OUI_BITS.contains(&rule.bits) {
        return fail(format!("bits is {}, not 24, 28 or 36", rule.bits));
    }
    let digits = usize::from(rule.bits / 4);
    if rule.prefix.len() != digits
        || !rule
            .prefix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return fail(format!(
            "prefix \"{}\" is not {digits} lowercase hexadecimal digits",
            rule.prefix
        ));
    }
    Ok(())
}

fn check_ttl(
    file: &'static str,
    id: &str,
    column: &str,
    ttl: u8,
) -> Result<(), ClassificationPackError> {
    if INITIAL_TTLS.contains(&ttl) {
        Ok(())
    } else {
        Err(invalid(
            file,
            Some(id),
            format!("{column} is {ttl}, not 64, 128 or 255"),
        ))
    }
}

/// The values `normalize.jsonl` defines, for looking up those the rules
/// yield.
struct KnownValues<'p> {
    os_names: HashMap<&'p str, DaiOsFamily>,
    /// Each OS version with the OS name it is of.
    os_versions: HashSet<(&'p str, &'p str)>,
    vendors: HashSet<&'p str>,
    products: HashSet<&'p str>,
}

impl<'p> KnownValues<'p> {
    fn new(rows: &'p [PackNormalizeRow]) -> Result<Self, ClassificationPackError> {
        let mut known = Self {
            os_names: HashMap::new(),
            os_versions: HashSet::new(),
            vendors: HashSet::new(),
            products: HashSet::new(),
        };
        let mut families = HashSet::new();
        for row in rows {
            let value = row.value.as_str();
            let fail = |reason| Err::<Self, _>(invalid(NORMALIZE, Some(value), reason));
            match row.kind {
                PackNormalizeKind::OsFamily => {
                    let Ok(family) = value.parse::<DaiOsFamily>() else {
                        return fail("the value is not an OS family");
                    };
                    if row.display.is_none() {
                        return fail("the os_family row has no display");
                    }
                    if !families.insert(family) {
                        return fail("the OS family has more than one row");
                    }
                }
                PackNormalizeKind::OsName => {
                    let Some(family) = row.family else {
                        return fail("the os_name row has no family");
                    };
                    match known.os_names.entry(value) {
                        Entry::Vacant(entry) => {
                            entry.insert(family);
                        }
                        Entry::Occupied(entry) if *entry.get() == family => {}
                        Entry::Occupied(_) => {
                            return fail("the OS name has rows with different families");
                        }
                    }
                }
                PackNormalizeKind::OsVersion => {
                    let Some(os_name) = &row.os_name else {
                        return fail("the os_version row has no os_name");
                    };
                    known.os_versions.insert((os_name, value));
                }
                PackNormalizeKind::Vendor => {
                    known.vendors.insert(value);
                }
                PackNormalizeKind::Product => {
                    known.products.insert(value);
                }
            }
        }
        if let Some(missing) = DaiOsFamily::ALL.iter().find(|f| !families.contains(f)) {
            return Err(invalid(
                NORMALIZE,
                Some(&missing.to_string()),
                "the OS family has no row",
            ));
        }
        Ok(known)
    }

    /// Checks that the rule's result has a value and that its values are
    /// defined.
    fn check_result(
        &self,
        file: &'static str,
        id: &str,
        result: &PackResult,
    ) -> Result<(), ClassificationPackError> {
        let fail = |reason: String| Err(invalid(file, Some(id), reason));
        if result.is_empty() {
            return fail("the result has no value".to_owned());
        }
        if let Some(name) = &result.os_name {
            let family = self.os_family(file, id, name)?;
            if let Some(yielded) = result.os_family
                && yielded != family
            {
                return fail(format!(
                    "OS family {yielded} is beside OS name \"{name}\", whose family is {family}"
                ));
            }
        }
        if let Some(version) = &result.os_version {
            let Some(name) = &result.os_name else {
                return fail(format!("OS version \"{version}\" has no OS name beside it"));
            };
            self.check_os_version(file, id, name, version)?;
        }
        result
            .vendor
            .as_deref()
            .map_or(Ok(()), |vendor| self.check_vendor(file, id, vendor))
    }

    /// Returns the family of the OS name the row `id` of `file` has,
    /// refusing a name that is not defined.
    fn os_family(
        &self,
        file: &'static str,
        id: &str,
        name: &str,
    ) -> Result<DaiOsFamily, ClassificationPackError> {
        self.os_names.get(name).copied().ok_or_else(|| {
            invalid(
                file,
                Some(id),
                format!("OS name \"{name}\" has no row in {NORMALIZE}"),
            )
        })
    }

    /// Checks that the OS version the row `id` of `file` has is defined
    /// under the OS name beside it.
    fn check_os_version(
        &self,
        file: &'static str,
        id: &str,
        name: &str,
        version: &str,
    ) -> Result<(), ClassificationPackError> {
        if self.os_versions.contains(&(name, version)) {
            Ok(())
        } else {
            Err(invalid(
                file,
                Some(id),
                format!(
                    "OS version \"{version}\" has no row under OS name \"{name}\" in {NORMALIZE}"
                ),
            ))
        }
    }

    fn check_vendor(
        &self,
        file: &'static str,
        id: &str,
        vendor: &str,
    ) -> Result<(), ClassificationPackError> {
        check_defined(&self.vendors, "vendor", file, id, vendor)
    }

    /// Checks that the product the row `subject` of `file` yields is
    /// defined.
    fn check_product(
        &self,
        file: &'static str,
        subject: &str,
        product: &str,
    ) -> Result<(), ClassificationPackError> {
        check_defined(&self.products, "product", file, subject, product)
    }
}

fn check_defined(
    defined: &HashSet<&str>,
    what: &str,
    file: &'static str,
    subject: &str,
    value: &str,
) -> Result<(), ClassificationPackError> {
    if defined.contains(value) {
        Ok(())
    } else {
        Err(invalid(
            file,
            Some(subject),
            format!("{what} \"{value}\" has no row in {NORMALIZE}"),
        ))
    }
}

/// Deserializes a calendar date written as `YYYY-MM-DD`, and in no other
/// form a [`Date`] can be parsed from.
fn deserialize_date<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Date, D::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse::<Date>()
        .ok()
        .filter(|date| date.year() >= 0 && date.to_string() == text)
        .ok_or_else(|| {
            D::Error::custom(format!(
                "\"{text}\" is not a calendar date written as YYYY-MM-DD"
            ))
        })
}

fn parse_json<T: DeserializeOwned>(
    file: &'static str,
    bytes: &[u8],
) -> Result<T, ClassificationPackError> {
    serde_json::from_slice(bytes).map_err(|e| invalid(file, None, e.to_string()))
}

/// Parses the rows of a `.jsonl` file, one per line. Blank lines are
/// skipped.
fn parse_rows<T: DeserializeOwned>(
    file: &'static str,
    bytes: &[u8],
) -> Result<Vec<T>, ClassificationPackError> {
    bytes
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.trim_ascii().is_empty())
        .map(|(index, line)| {
            serde_json::from_slice(line).map_err(|e| {
                let error = e.to_string();
                // The error's own position counts from the start of the row.
                let reason = error
                    .rsplit_once(" at line ")
                    .map_or(error.as_str(), |(reason, _)| reason);
                invalid(
                    file,
                    row_subject(line).as_deref(),
                    format!("line {}: {reason}", index + 1),
                )
            })
        })
        .collect()
}

/// Returns what names a row that does not parse as one of its file: its
/// rule id, or the value or the name it defines.
fn row_subject(line: &[u8]) -> Option<String> {
    let row: serde_json::Value = serde_json::from_slice(line).ok()?;
    ["id", "value", "name"]
        .iter()
        .find_map(|column| row.get(column)?.as_str().map(ToOwned::to_owned))
}
