//! Matching the inputs of a device against the rules of the applied pack,
//! and choosing the values of its classification from what matched.

use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap},
    rc::Rc,
    sync::Arc,
};

use regex::Regex;
use review_protocol::types::{DaiObservationBody, DaiSide, DaiSoftwareSource};
use ua_parser::os;

use super::{
    ClassificationTables, DaiConfidence, DaiConflictCandidate, DaiDeviceClassification,
    DaiDeviceRole, DaiDeviceType, DaiInferenceEvidence, DaiInferenceOrigin, DaiInferredField,
    DaiInferredRole, DaiInferredValue, DaiInputKind, DaiOperatorClassification, DaiOsFamily,
    PackDhcpRule, PackMdnsRule, PackProtocol, PackResult, PackSynRule, PackUaMapRule, SelfReport,
    pack::{INITIAL_TTLS, OUI_BITS},
    tables::CompiledRules,
};

/// The most evidence entries, and the most conflict candidates, of a field.
const MAX_ENTRIES: usize = 16;
/// The most bytes of an observed value in an evidence entry.
const MAX_OBSERVED_LEN: usize = 1024;
/// The bit of the first byte of a locally administered MAC address.
const MAC_LOCAL_BIT: u8 = 0x02;
/// What an SSH banner starts with, before the protocol version.
const SSH_PREFIX: &str = "SSH-";
/// The pack product source of ua-parser browser and client families.
const UA_PRODUCT_SOURCE: &str = "uap-core";

/// The indexes of the rules a text matches, by text.
type TextMatches = HashMap<String, Rc<[usize]>>;

/// One consistent set of tables, with the texts already matched against it.
///
/// Computing a device again from all its inputs matches the same banners and
/// user agents each time, and their regexes are what a computation costs, so
/// the computations of one transaction share a matcher.
pub(crate) struct Matcher {
    tables: Arc<ClassificationTables>,
    texts: RefCell<HashMap<DaiInputKind, TextMatches>>,
}

/// The inputs of one device matched so far.
pub(crate) struct DeviceInputs<'m> {
    matcher: &'m Matcher,
    matches: Vec<RuleMatch<'m>>,
    services: BTreeSet<(u16, u8)>,
    mdns: BTreeSet<String>,
    vendor_classes: BTreeSet<String>,
    dhcp_server: bool,
}

/// A rule that matched an input row: one candidate for each field it has.
///
/// The order of the first four fields, the grade highest first, is the order
/// of the evidence. They also identify a candidate, rule ids being unique in
/// a pack.
struct RuleMatch<'m> {
    grade: DaiConfidence,
    input: DaiInputKind,
    rule_id: &'m str,
    observed: Rc<str>,
    device_type: Option<DaiDeviceType>,
    /// The family of the result or, if it has none, of its OS name.
    os_family: Option<DaiOsFamily>,
    os_name: Option<&'m str>,
    os_version: Option<&'m str>,
    vendor: Option<&'m str>,
}

impl RuleMatch<'_> {
    fn order(&self) -> (Reverse<DaiConfidence>, DaiInputKind, &str, &str) {
        (
            Reverse(self.grade),
            self.input,
            self.rule_id,
            &self.observed,
        )
    }

    fn evidence(&self) -> DaiInferenceEvidence {
        DaiInferenceEvidence {
            input: self.input,
            rule_id: Some(self.rule_id.to_owned()),
            observed: (*self.observed).to_owned(),
        }
    }
}

impl Matcher {
    pub(crate) fn new(tables: Arc<ClassificationTables>) -> Self {
        Self {
            tables,
            texts: RefCell::default(),
        }
    }

    /// Returns the tables it matches against.
    pub(crate) fn tables(&self) -> &ClassificationTables {
        &self.tables
    }

    /// Tests only the fields that identify a DHCP or SYN fingerprint.
    pub(crate) fn fingerprint_matches(&self, body: &DaiObservationBody) -> bool {
        let Some(rules) = self.tables.rules.as_ref() else {
            return false;
        };
        match body {
            DaiObservationBody::DhcpFingerprint {
                param_req_list,
                class_id,
                ..
            } => {
                let text = class_id_text(class_id);
                rules
                    .pack
                    .dhcp
                    .iter()
                    .zip(&rules.regexes.dhcp_class_id)
                    .any(|(rule, regex)| {
                        rule.param_req_list == *param_req_list
                            && regex
                                .as_ref()
                                .is_none_or(|r| !text.is_empty() && r.is_match(&text))
                    })
            }
            DaiObservationBody::SynFingerprint { .. } => {
                rules.pack.syn.iter().any(|rule| syn_matches(rule, body))
            }
            _ => false,
        }
    }

    /// Tests a normalized fingerprint value without retaining other observation columns.
    pub(crate) fn fingerprint_value_matches(&self, value: &serde_json::Value) -> bool {
        let Some(rules) = self.tables.rules.as_ref() else {
            return false;
        };
        if let Some(options) = value.get("param_req_list") {
            rules
                .pack
                .dhcp
                .iter()
                .zip(&rules.regexes.dhcp_class_id)
                .any(|(rule, regex)| {
                    serde_json::json!(rule.param_req_list) == *options
                        && regex.as_ref().is_none_or(|regex| {
                            value
                                .get("class_id")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|text| !text.is_empty() && regex.is_match(text))
                        })
                })
        } else {
            rules.pack.syn.iter().any(|rule| {
                value.get("ttl") == Some(&serde_json::json!(rule.ttl))
                    && value.get("df") == Some(&serde_json::json!(rule.df))
                    && value.get("window") == Some(&serde_json::json!(rule.window))
                    && value.get("options") == Some(&serde_json::json!(rule.options))
                    && rule.window_scale.is_none_or(|scale| {
                        value.get("window_scale") == Some(&serde_json::json!(scale))
                    })
                    && rule
                        .mss
                        .is_none_or(|mss| value.get("mss") == Some(&serde_json::json!(mss)))
            })
        }
    }

    /// Returns whether a pack is applied; without one no input matches.
    pub(crate) fn has_rules(&self) -> bool {
        self.tables.rules.is_some()
    }

    /// Returns the inputs of a device, none yet.
    pub(crate) fn inputs(&self) -> DeviceInputs<'_> {
        DeviceInputs {
            matcher: self,
            matches: Vec::new(),
            services: BTreeSet::new(),
            mdns: BTreeSet::new(),
            vendor_classes: BTreeSet::new(),
            dhcp_server: false,
        }
    }

    /// Returns whether `ua-parser`, with the regexes of the applied pack,
    /// reads the client user agent `text` as Windows 10.
    pub(crate) fn is_windows_10_user_agent(&self, text: &str) -> bool {
        self.tables.rules.as_ref().is_some_and(|rules| {
            rules
                .regexes
                .user_agent
                .os
                .extract(text)
                .is_some_and(|os| os.os == "Windows" && os.major.as_deref() == Some("10"))
        })
    }

    /// Extracts canonical products and optional versions from one software row.
    pub(crate) fn software_products(
        &self,
        side: DaiSide,
        source: DaiSoftwareSource,
        text: &str,
    ) -> Vec<(String, Option<String>)> {
        let Some(rules) = self.tables.rules.as_ref() else {
            return Vec::new();
        };
        match source {
            DaiSoftwareSource::HttpUserAgent if side == DaiSide::Client => {
                let Some(ua) = rules.regexes.user_agent.ua.extract(text) else {
                    return Vec::new();
                };
                let parts: Vec<&str> = [ua.major, ua.minor, ua.patch, ua.patch_minor]
                    .into_iter()
                    .take_while(|part| part.is_some_and(|part| !part.is_empty()))
                    .flatten()
                    .collect();
                let version = (!parts.is_empty()).then(|| parts.join("."));
                rules
                    .pack
                    .products
                    .iter()
                    .filter(|row| row.source == UA_PRODUCT_SOURCE && row.name == ua.family)
                    .map(|row| (row.product.clone(), version.clone()))
                    .collect()
            }
            DaiSoftwareSource::Ssh => {
                let text = ssh_software(text);
                self.text_matches(rules, DaiInputKind::SshBanner, text)
                    .iter()
                    .filter_map(|index| {
                        let rule = rules.pack.ssh.get(*index)?;
                        let product = rule.product.as_ref()?;
                        let version = rule
                            .version_group
                            .and_then(|group| {
                                rules
                                    .regexes
                                    .ssh
                                    .get(*index)?
                                    .as_ref()?
                                    .captures(text)?
                                    .get(usize::try_from(group).ok()?)
                                    .map(|value| value.as_str().to_owned())
                            })
                            .filter(|value| !value.is_empty());
                        Some((product.clone(), version))
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// Returns the indexes, in their file, of the rules of `kind`, one whose
    /// rules match a whole text, that match `text`.
    fn text_matches(&self, rules: &CompiledRules, kind: DaiInputKind, text: &str) -> Rc<[usize]> {
        if let Some(known) = self
            .texts
            .borrow()
            .get(&kind)
            .and_then(|texts| texts.get(text))
        {
            return Rc::clone(known);
        }
        let regexes = &rules.regexes;
        let found: Rc<[usize]> = match kind {
            _ if text.is_empty() => Rc::default(),
            DaiInputKind::DhcpVendorClass => matching(&regexes.dhcp_vendor_class, text),
            DaiInputKind::Ssdp => matching(&regexes.ssdp, text),
            DaiInputKind::SshBanner => matching(&regexes.ssh, text),
            DaiInputKind::UserAgent => {
                let os = regexes.user_agent.os.extract(text);
                let device = regexes.user_agent.dev.extract(text).map(|dev| dev.device);
                let of_os = os.iter().flat_map(|os| {
                    let of_family = rules.index.ua_os.get(&*os.os).into_iter().flatten();
                    of_family.filter(|index| {
                        let rule = rules.pack.ua_map.get(**index);
                        rule.is_some_and(|rule| os_version_matches(rule, os))
                    })
                });
                let of_device = device.and_then(|family| rules.index.ua_device.get(&*family));
                of_os
                    .chain(of_device.into_iter().flatten())
                    .copied()
                    .collect()
            }
            _ => Rc::default(),
        };
        self.texts
            .borrow_mut()
            .entry(kind)
            .or_default()
            .insert(text.to_owned(), Rc::clone(&found));
        found
    }
}

impl<'m> DeviceInputs<'m> {
    fn rules(&self) -> Option<&'m CompiledRules> {
        self.matcher.tables.rules.as_ref()
    }

    /// Adds a MAC identifier, as lowercase colon-separated hexadecimal.
    pub(crate) fn add_mac(&mut self, mac: &str) {
        let Some(rules) = self.rules() else { return };
        let digits: String = mac.chars().filter(|c| *c != ':').collect();
        let is_local = digits
            .get(..2)
            .and_then(|byte| u8::from_str_radix(byte, 16).ok())
            .is_none_or(|byte| byte & MAC_LOCAL_BIT != 0);
        if is_local {
            return;
        }
        let longest = OUI_BITS
            .iter()
            .rev()
            .filter_map(|bits| digits.get(..usize::from(bits / 4)))
            .find_map(|prefix| rules.index.oui.get(prefix));
        let observed = cut(mac);
        for rule in rows(&rules.pack.oui, longest.into_iter().flatten()) {
            self.matches.push(RuleMatch {
                grade: rule.grade,
                input: DaiInputKind::Oui,
                rule_id: &rule.id,
                observed: Rc::clone(&observed),
                device_type: None,
                os_family: None,
                os_name: None,
                os_version: None,
                vendor: Some(&rule.vendor),
            });
        }
    }

    /// Adds the body of a DHCP fingerprint or of an observed attribute; one
    /// of a kind that is not an input adds nothing.
    pub(crate) fn add_body(&mut self, body: &DaiObservationBody) {
        let Some(rules) = self.rules() else { return };
        match body {
            DaiObservationBody::DhcpFingerprint {
                param_req_list,
                class_id,
                ..
            } => {
                let class_id = class_id_text(class_id);
                if !class_id.is_empty() {
                    self.vendor_classes.insert(class_id.clone());
                }
                let observed = cut(&number_list(param_req_list));
                let listed = rules.index.dhcp.get(param_req_list).into_iter().flatten();
                for index in listed {
                    let Some(rule) = rules.pack.dhcp.get(*index) else {
                        continue;
                    };
                    let regex = rules.regexes.dhcp_class_id.get(*index);
                    if dhcp_conditions_hold(rule, regex.and_then(Option::as_ref), &class_id, body) {
                        self.push(
                            DaiInputKind::Dhcp,
                            &rule.id,
                            rule.grade,
                            &observed,
                            &rule.result,
                        );
                    }
                }
                let observed = cut(&class_id);
                let matched =
                    self.matcher
                        .text_matches(rules, DaiInputKind::DhcpVendorClass, &class_id);
                for rule in rows(&rules.pack.dhcp_vendor_class, matched.iter()) {
                    self.push(
                        DaiInputKind::DhcpVendorClass,
                        &rule.id,
                        rule.grade,
                        &observed,
                        &rule.result,
                    );
                }
            }
            DaiObservationBody::MdnsAdvert { services, txt, .. } => {
                self.mdns.extend(services.iter().cloned());
                for (rule, regex) in rules.pack.mdns.iter().zip(&rules.regexes.mdns) {
                    if let Some(observed) = mdns_match(rule, regex.as_ref(), services, txt) {
                        let observed = cut(&observed);
                        self.push(
                            DaiInputKind::Mdns,
                            &rule.id,
                            rule.grade,
                            &observed,
                            &rule.result,
                        );
                    }
                }
            }
            DaiObservationBody::SynFingerprint { .. } => {
                let observed = cut(&syn_text(body));
                for rule in rules.pack.syn.iter().filter(|rule| syn_matches(rule, body)) {
                    self.push(
                        DaiInputKind::Syn,
                        &rule.id,
                        rule.grade,
                        &observed,
                        &rule.result,
                    );
                }
            }
            DaiObservationBody::SsdpAdvert { server, .. } => {
                let observed = cut(server);
                let matched = self.matcher.text_matches(rules, DaiInputKind::Ssdp, server);
                for rule in rows(&rules.pack.ssdp, matched.iter()) {
                    self.push(
                        DaiInputKind::Ssdp,
                        &rule.id,
                        rule.grade,
                        &observed,
                        &rule.result,
                    );
                }
            }
            _ => {}
        }
    }

    /// Adds a software string; one that is not an input adds nothing.
    pub(crate) fn add_software(&mut self, side: DaiSide, source: DaiSoftwareSource, text: &str) {
        let Some(rules) = self.rules() else { return };
        match (source, side) {
            (DaiSoftwareSource::HttpUserAgent, DaiSide::Client) => {
                let kind = DaiInputKind::UserAgent;
                let observed = cut(text);
                let matched = self.matcher.text_matches(rules, kind, text);
                for rule in rows(&rules.pack.ua_map, matched.iter()) {
                    let grade = rule.grade.min(DaiConfidence::Medium);
                    self.push(kind, &rule.id, grade, &observed, &rule.result);
                }
            }
            (DaiSoftwareSource::Ssh, _) => {
                let kind = DaiInputKind::SshBanner;
                let observed = cut(text);
                let matched = self.matcher.text_matches(rules, kind, ssh_software(text));
                for rule in rows(&rules.pack.ssh, matched.iter()) {
                    if let Some(result) = &rule.result {
                        self.push(kind, &rule.id, rule.grade, &observed, result);
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns all OS families from medium or high rule candidates.
    pub(crate) fn os_families(&self) -> BTreeSet<DaiOsFamily> {
        self.matches
            .iter()
            .filter(|m| m.grade >= DaiConfidence::Medium)
            .filter_map(|m| m.os_family)
            .collect()
    }

    /// Returns whether one of the inputs matched a rule that yields the OS
    /// `name`, together with `version` if one is given, with a grade of at
    /// least `floor`.
    pub(crate) fn gives_os(&self, name: &str, version: Option<&str>, floor: DaiConfidence) -> bool {
        self.matches.iter().any(|m| {
            m.grade >= floor
                && m.os_name == Some(name)
                && version.is_none_or(|version| m.os_version == Some(version))
        })
    }

    /// Adds a service that has not been removed, without an age window.
    pub(crate) fn add_service(&mut self, port: u16, proto: u8) {
        self.services.insert((port, proto));
    }

    /// Sets the device's DHCP server flag: whether it was seen as a DHCP
    /// server and retention has not ended that with the customer's history.
    pub(crate) fn set_dhcp_server(&mut self, value: bool) {
        self.dhcp_server = value;
    }

    fn role_matches(&self) -> RoleMatches {
        let mut result: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let Some(rules) = self.rules() else {
            return result;
        };
        for (rule, regex) in rules
            .pack
            .roles
            .iter()
            .zip(&rules.regexes.role_dhcp_vendor_class)
        {
            let mut evidence = Vec::new();
            let mut holds = true;
            let mut add = |input, observed: &str| {
                evidence.push((
                    rule.grade,
                    DaiInferenceEvidence {
                        input,
                        rule_id: Some(rule.id.clone()),
                        observed: cut(observed).to_string(),
                    },
                ));
            };
            for (list, all) in [(&rule.all_services, true), (&rule.any_service, false)] {
                if let Some(list) = list {
                    let mut count = 0;
                    for service in list {
                        let (proto, name) = match service.proto {
                            PackProtocol::Tcp => (6, "tcp"),
                            PackProtocol::Udp => (17, "udp"),
                        };
                        if self.services.contains(&(service.port, proto)) {
                            count += 1;
                            add(DaiInputKind::Service, &format!("{}/{name}", service.port));
                        }
                    }
                    holds &= count > 0 && (!all || count == list.len());
                }
            }
            if let Some(list) = &rule.any_mdns_service {
                let mut found = false;
                for name in list.iter().filter(|name| self.mdns.contains(*name)) {
                    found = true;
                    add(DaiInputKind::Mdns, name);
                }
                holds &= found;
            }
            if let Some(value) = rule.dhcp_server {
                holds &= value == self.dhcp_server;
                add(
                    DaiInputKind::DhcpServer,
                    if self.dhcp_server { "true" } else { "false" },
                );
            }
            if rule.dhcp_vendor_class.is_some() {
                let mut found = false;
                for value in self
                    .vendor_classes
                    .iter()
                    .filter(|value| regex.as_ref().is_some_and(|r| r.is_match(value)))
                {
                    found = true;
                    add(DaiInputKind::DhcpVendorClass, value);
                }
                holds &= found;
            }
            if holds {
                result.entry(rule.role).or_default().extend(evidence);
            }
        }
        result
    }

    fn push(
        &mut self,
        input: DaiInputKind,
        rule_id: &'m str,
        grade: DaiConfidence,
        observed: &Rc<str>,
        result: &'m PackResult,
    ) {
        let os_name = result.os_name.as_deref();
        let os_family = result.os_family.or_else(|| {
            let families = &self.rules()?.index.os_families;
            families.get(os_name?).copied()
        });
        self.matches.push(RuleMatch {
            grade,
            input,
            rule_id,
            observed: Rc::clone(observed),
            device_type: result.device_type,
            os_family,
            os_name,
            os_version: result.os_version.as_deref(),
            vendor: result.vendor.as_deref(),
        });
    }

    /// Returns the classification the inputs give a device on which an
    /// operator set `set` and whose self-report is `report`, computed at `now`.
    pub(crate) fn classify(
        mut self,
        set: &DaiOperatorClassification,
        report: Option<&SelfReport>,
        now: i64,
    ) -> DaiDeviceClassification {
        self.matches
            .sort_unstable_by(|a, b| a.order().cmp(&b.order()));
        self.matches.dedup_by(|a, b| a.order() == b.order());
        let matches = &self.matches;

        let role_matches = self.role_matches();
        let roles = infer_roles(&role_matches, set, report);
        let reported_type = report.and_then(|report| report.device_type);
        let mut device_type = set_or(set.device_type, reported_type, || {
            choose(matches.iter().filter_map(|m| Some((m.device_type?, m))))
        });
        if device_type.inferred.is_none() && device_type.conflict.is_empty() {
            device_type = type_from_roles(&roles, &role_matches);
        }
        let reported_vendor = report.and_then(|report| report.vendor.clone());
        let vendor = set_or(set.vendor.clone(), reported_vendor, || {
            choose(matches.iter().filter_map(|m| Some((m.vendor?, m))))
        });
        // A set name has its family set with it, so going down from the
        // family keeps the open fields consistent with those decided before.
        let reported_family = report.and_then(|report| report.os_family);
        let os_family = set_or(set.os_family, reported_family, || {
            choose(matches.iter().filter_map(|m| Some((m.os_family?, m))))
        });
        let family = os_family.value().copied();
        // A reported name counts only under the reported family, and a
        // reported version only under the reported name.
        let reported_name = report
            .filter(|report| family.is_some() && report.os_family == family)
            .and_then(|report| report.os_name.clone());
        let os_name = set_or(set.os_name.clone(), reported_name, || {
            choose(
                matches
                    .iter()
                    .filter(|m| family.is_some() && m.os_family == family)
                    .filter_map(|m| Some((m.os_name?, m))),
            )
        });
        let name = os_name.value().map(String::as_str);
        let reported_version = report
            .filter(|report| name.is_some() && report.os_name.as_deref() == name)
            .and_then(|report| report.os_version.clone());
        let os_version = set_or(set.os_version.clone(), reported_version, || {
            choose(
                matches
                    .iter()
                    .filter(|m| name.is_some() && m.os_name == name)
                    .filter_map(|m| Some((m.os_version?, m))),
            )
        });
        DaiDeviceClassification {
            device_type,
            os_family,
            os_name,
            os_version,
            vendor,
            roles,
            pack_version: self.matcher.tables.version(),
            computed_at: Some(now),
            self_report: report.map(|report| report.endpoint),
        }
    }
}

type RoleMatches = BTreeMap<DaiDeviceRole, Vec<(DaiConfidence, DaiInferenceEvidence)>>;

fn evidence_order(
    entry: &(DaiConfidence, DaiInferenceEvidence),
) -> (Reverse<DaiConfidence>, DaiInputKind, Option<&str>, &str) {
    (
        Reverse(entry.0),
        entry.1.input,
        entry.1.rule_id.as_deref(),
        &entry.1.observed,
    )
}

fn infer_roles(
    matches: &RoleMatches,
    set: &DaiOperatorClassification,
    report: Option<&SelfReport>,
) -> Vec<DaiInferredRole> {
    let reported = report.and_then(|report| report.role);
    matches
        .keys()
        .chain(&set.add_roles)
        .chain(&reported)
        .copied()
        .collect::<BTreeSet<_>>()
        .difference(&set.remove_roles)
        .map(|role| {
            if set.add_roles.contains(role) {
                return DaiInferredRole {
                    role: *role,
                    grade: None,
                    origin: DaiInferenceOrigin::DeviceOperator,
                    evidence: Vec::new(),
                };
            }
            if reported == Some(*role) {
                return DaiInferredRole {
                    role: *role,
                    grade: Some(DaiConfidence::High),
                    origin: DaiInferenceOrigin::SelfReport,
                    evidence: Vec::new(),
                };
            }
            let mut entries = matches.get(role).cloned().unwrap_or_default();
            entries.sort_unstable_by(|a, b| evidence_order(a).cmp(&evidence_order(b)));
            entries.dedup();
            DaiInferredRole {
                role: *role,
                grade: entries.first().map(|entry| entry.0),
                origin: DaiInferenceOrigin::Pack,
                evidence: entries
                    .into_iter()
                    .take(MAX_ENTRIES)
                    .map(|entry| entry.1)
                    .collect(),
            }
        })
        .collect()
}

fn type_from_roles(
    roles: &[DaiInferredRole],
    matches: &RoleMatches,
) -> DaiInferredField<DaiDeviceType> {
    let mut candidates = Vec::new();
    for role in roles {
        let value = match role.role {
            DaiDeviceRole::DomainController
            | DaiDeviceRole::DnsServer
            | DaiDeviceRole::DhcpServer => DaiDeviceType::Server,
            DaiDeviceRole::Printer => DaiDeviceType::Printer,
            DaiDeviceRole::IotCandidate | DaiDeviceRole::SharedIpOwner => continue,
        };
        let entries = if role.origin == DaiInferenceOrigin::DeviceOperator {
            vec![(DaiConfidence::Medium, None)]
        } else {
            matches
                .get(&role.role)
                .into_iter()
                .flatten()
                .map(|(grade, evidence)| {
                    (
                        (*grade).min(DaiConfidence::Medium),
                        evidence.rule_id.clone(),
                    )
                })
                .collect()
        };
        for (grade, rule_id) in entries {
            candidates.push(DaiConflictCandidate {
                value,
                grade,
                evidence: DaiInferenceEvidence {
                    input: DaiInputKind::Role,
                    rule_id,
                    observed: role.role.to_string(),
                },
            });
        }
    }
    candidates.sort_unstable_by(|a, b| {
        (
            Reverse(a.grade),
            a.evidence.rule_id.as_deref(),
            &a.evidence.observed,
        )
            .cmp(&(
                Reverse(b.grade),
                b.evidence.rule_id.as_deref(),
                &b.evidence.observed,
            ))
    });
    candidates.dedup();
    let Some(first) = candidates.first() else {
        return DaiInferredField::default();
    };
    if candidates
        .iter()
        .any(|candidate| candidate.value != first.value)
    {
        return DaiInferredField {
            inferred: None,
            evidence: Vec::new(),
            conflict: candidates.into_iter().take(MAX_ENTRIES).collect(),
        };
    }
    DaiInferredField {
        inferred: Some(DaiInferredValue {
            value: first.value,
            grade: Some(first.grade),
            origin: DaiInferenceOrigin::Pack,
        }),
        evidence: candidates
            .into_iter()
            .take(MAX_ENTRIES)
            .map(|candidate| candidate.evidence)
            .collect(),
        conflict: Vec::new(),
    }
}

/// Returns the field with the value an operator set, if none is set with the
/// one an endpoint `reported`, and if there is none either the one `choose`
/// gives.
fn set_or<V>(
    set: Option<V>,
    reported: Option<V>,
    choose: impl FnOnce() -> DaiInferredField<V>,
) -> DaiInferredField<V> {
    match (set, reported) {
        (Some(value), _) => DaiInferredField::set_by_operator(value),
        (None, Some(value)) => DaiInferredField::reported(value),
        (None, None) => choose(),
    }
}

/// Chooses the value of a field from its candidates, each a value and the
/// match yielding it, in the order of the evidence.
fn choose<'a, 'm: 'a, T: Copy + Ord, V: From<T>>(
    candidates: impl Iterator<Item = (T, &'a RuleMatch<'m>)>,
) -> DaiInferredField<V> {
    let candidates: Vec<_> = candidates.collect();
    let mut values: BTreeMap<T, (DaiConfidence, BTreeSet<DaiInputKind>)> = BTreeMap::new();
    for (value, matched) in &candidates {
        let (grade, inputs) = values
            .entry(*value)
            .or_insert_with(|| (matched.grade, BTreeSet::new()));
        *grade = matched.grade.max(*grade);
        inputs.insert(matched.input);
    }
    let graded: Vec<(T, DaiConfidence)> = values
        .into_iter()
        .map(|(value, (grade, inputs))| {
            let grade = if inputs.len() > 1 {
                raised(grade)
            } else {
                grade
            };
            (value, grade)
        })
        .collect();
    let Some(highest) = graded.iter().map(|(_, grade)| *grade).max() else {
        return DaiInferredField::default();
    };
    let chosen: BTreeSet<T> = graded
        .into_iter()
        .filter(|(_, grade)| *grade == highest)
        .map(|(value, _)| value)
        .collect();
    let kept = candidates
        .into_iter()
        .filter(|(value, _)| chosen.contains(value))
        .take(MAX_ENTRIES);
    if let (Some(value), 1) = (chosen.first(), chosen.len()) {
        return DaiInferredField {
            inferred: Some(DaiInferredValue {
                value: (*value).into(),
                grade: Some(highest),
                origin: DaiInferenceOrigin::Pack,
            }),
            evidence: kept.map(|(_, matched)| matched.evidence()).collect(),
            conflict: Vec::new(),
        };
    }
    DaiInferredField {
        inferred: None,
        evidence: Vec::new(),
        conflict: kept
            .map(|(value, matched)| DaiConflictCandidate {
                value: value.into(),
                grade: matched.grade,
                evidence: matched.evidence(),
            })
            .collect(),
    }
}

fn raised(grade: DaiConfidence) -> DaiConfidence {
    match grade {
        DaiConfidence::Low => DaiConfidence::Medium,
        DaiConfidence::Medium | DaiConfidence::High => DaiConfidence::High,
    }
}

/// Returns the rows of `file` at `indexes`.
fn rows<'r, 'i, R>(
    file: &'r [R],
    indexes: impl Iterator<Item = &'i usize>,
) -> impl Iterator<Item = &'r R> {
    indexes.filter_map(|index| file.get(*index))
}

/// Returns the indexes of the regexes that match `text`.
fn matching(regexes: &[Option<Regex>], text: &str) -> Rc<[usize]> {
    regexes
        .iter()
        .enumerate()
        .filter(|(_, regex)| regex.as_ref().is_some_and(|regex| regex.is_match(text)))
        .map(|(index, _)| index)
        .collect()
}

/// Returns the text option 60 is matched as, empty if it is absent.
pub(crate) fn class_id_text(class_id: &[u8]) -> String {
    std::str::from_utf8(class_id).map_or_else(
        |_| data_encoding::HEXLOWER.encode(class_id),
        ToOwned::to_owned,
    )
}

/// Returns whether every optional condition of `rule`, `class_id_regex`
/// being the compiled one, holds for the DHCP fingerprint `body`, whose
/// option 60 is `class_id` as text.
fn dhcp_conditions_hold(
    rule: &PackDhcpRule,
    class_id_regex: Option<&Regex>,
    class_id: &str,
    body: &DaiObservationBody,
) -> bool {
    let DaiObservationBody::DhcpFingerprint {
        client_id_type,
        client_arch,
        ip_ttl,
        ..
    } = body
    else {
        return false;
    };
    class_id_regex.is_none_or(|regex| !class_id.is_empty() && regex.is_match(class_id))
        && (rule.client_id_type.is_none() || rule.client_id_type == *client_id_type)
        && rule
            .client_arch
            .as_ref()
            .is_none_or(|arch| !client_arch.is_empty() && arch == client_arch)
        && (rule.ip_ttl.is_none() || rule.ip_ttl == ip_ttl.map(raised_ttl))
}

/// Returns the initial TTL a packet seen with `ttl` is taken to have had.
pub(crate) fn raised_ttl(ttl: u8) -> u8 {
    INITIAL_TTLS
        .into_iter()
        .find(|initial| ttl <= *initial)
        .unwrap_or(u8::MAX)
}

/// Returns what of an mDNS advertisement `rule`, `regex` being its compiled
/// pattern, matches, or `None` if it does not match.
fn mdns_match(
    rule: &PackMdnsRule,
    regex: Option<&Regex>,
    services: &[String],
    txt: &[String],
) -> Option<String> {
    let service = match &rule.service {
        Some(service) if service.is_empty() || !services.contains(service) => return None,
        service => service.as_deref(),
    };
    let entry = match &rule.txt_key {
        Some(key) => Some(txt.iter().find(|entry| {
            entry.split_once('=').is_some_and(|(entry_key, value)| {
                entry_key == key
                    && !value.is_empty()
                    && regex.is_some_and(|regex| regex.is_match(value))
            })
        })?),
        None => None,
    };
    match (service, entry) {
        (Some(service), Some(entry)) => Some(format!("{service} {entry}")),
        (Some(service), None) => Some(service.to_owned()),
        (None, entry) => entry.cloned(),
    }
}

/// Returns whether the OS version columns `rule` has match `os`, an operating
/// system of its family. An empty `os_minor` matches one without a minor
/// version, which the parser never gives as an empty text.
fn os_version_matches(rule: &PackUaMapRule, os: &os::ValueRef<'_>) -> bool {
    rule.os_major
        .as_deref()
        .is_none_or(|major| os.major.as_deref() == Some(major))
        && rule
            .os_minor
            .as_deref()
            .is_none_or(|minor| os.minor.as_deref().unwrap_or_default() == minor)
}

fn syn_matches(rule: &PackSynRule, body: &DaiObservationBody) -> bool {
    let DaiObservationBody::SynFingerprint {
        ip_ttl,
        df,
        window,
        window_scale,
        mss,
        options,
        ..
    } = body
    else {
        return false;
    };
    rule.ttl == raised_ttl(*ip_ttl)
        && rule.df == *df
        && rule.window == *window
        && rule.options == *options
        && (rule.window_scale.is_none() || rule.window_scale == *window_scale)
        && (rule.mss.is_none() || rule.mss == *mss)
}

/// Returns the fields of a TCP SYN fingerprint that rules compare, as text.
fn syn_text(body: &DaiObservationBody) -> String {
    let DaiObservationBody::SynFingerprint {
        ip_ttl,
        df,
        window,
        window_scale,
        mss,
        options,
        ..
    } = body
    else {
        return String::new();
    };
    let or_none = |number: Option<u16>| number.map_or("none".to_owned(), |n| n.to_string());
    format!(
        "ttl={ip_ttl} df={df} window={window} window_scale={} mss={} options={}",
        or_none(window_scale.map(u16::from)),
        or_none(*mss),
        number_list(options)
    )
}

/// Returns an SSH banner without its leading `SSH-<version>-`, or the whole
/// text if it does not start so.
fn ssh_software(banner: &str) -> &str {
    banner
        .strip_prefix(SSH_PREFIX)
        .and_then(|rest| rest.split_once('-'))
        .filter(|(version, _)| !version.is_empty())
        .map_or(banner, |(_, software)| software)
}

/// Returns `numbers` in decimal, separated by commas.
fn number_list(numbers: &[u8]) -> String {
    let texts: Vec<String> = numbers.iter().map(u8::to_string).collect();
    texts.join(",")
}

/// Returns `text` cut at [`MAX_OBSERVED_LEN`] bytes, on a character boundary.
fn cut(text: &str) -> Rc<str> {
    let mut end = text.len().min(MAX_OBSERVED_LEN);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Rc::from(text.get(..end).unwrap_or_default())
}
