//! What each check matches: judging one device by one check.

mod silent;

use std::{
    cell::{OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
};

use anyhow::{Context, Result};
use jiff::tz::Offset;
use review_protocol::types::{DaiHostTable, DaiHostTableId, DaiSide, DaiSoftwareSource};
use uuid::Uuid;

pub(super) use self::silent::SensorPlaces;
use super::{
    super::{
        Dai, DaiDeviceCheck, DaiNetworkSites, DaiRead,
        context::DaiCriticality,
        cursor::DAY,
        customer_key,
        device::{
            Activity, DeviceRow, Identifier, IdentifierKind, IdentifierRow, SeenTimes, Verdict,
            decode_address_key, decode_software_key, device_prefix, identifier_key,
        },
        device_read::{current_ips, side_from_number, source_from_number},
        duplicate_candidate::DevicePair,
        endpoint::{ReportRow, endpoint_key},
        observation::ActivityRow,
        observed::{AttributeRow, ObservedRow, fingerprint_prefix},
        watched_time::WatchedTime,
    },
    DaiCheckReason, DaiGradeFloor, DaiNotJudgedReason, MatchRow, Run,
};
use crate::{
    SentaEndpointIpHistory,
    classification::{
        DaiDeviceClassification, DaiDeviceType, DaiInferenceOrigin, DaiInferredField,
        DaiInferredValue, DaiOsFamily, DeviceInputs,
    },
};

/// How long after it was last seen an input, an address activity or an
/// endpoint address counts as recent: 30 days.
const RECENT: i64 = 30 * DAY;

/// A period in which an endpoint reported an address, with the time it shares with one in
/// which the device held it.
type OtherReport = (SentaEndpointIpHistory, (i64, i64));

/// What a check says of a device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    NoMatch,
    Match(DaiCheckReason),
    NotJudged(DaiNotJudgedReason),
}

/// A device to judge.
pub(super) struct Subject {
    pub(super) device: Uuid,
    pub(super) row: DeviceRow,
    /// Its stored classification, read when a check first needs it.
    classification: OnceCell<DaiDeviceClassification>,
}

impl Subject {
    pub(super) fn new(device: Uuid, row: DeviceRow) -> Self {
        Self {
            device,
            row,
            classification: OnceCell::new(),
        }
    }
}

/// Judges devices by what `reader` sees, at the time and by the settings and
/// the pack of one evaluation.
pub(super) struct Judge<'r, 'd, R: ?Sized> {
    dai: &'r Dai<'d>,
    pub(super) reader: &'r R,
    run: &'r Run,
    /// The tokens of the customer's sites.
    sites: OnceCell<BTreeSet<String>>,
    /// The number of sites each recently active address was active at.
    active_sites: OnceCell<HashMap<IpAddr, usize>>,
    /// The devices that may be the same machine as another because of an endpoint.
    undecided: OnceCell<BTreeSet<Uuid>>,
    /// The device of each endpoint looked up so far, `None` for one without.
    endpoint_devices: RefCell<HashMap<Uuid, Option<Uuid>>>,
    network_sites: OnceCell<DaiNetworkSites>,
    /// The sites `dai host evidence` has rows at.
    evidence_sites: OnceCell<Vec<String>>,
    /// What each sensor looked up so far has watched, `None` for one without a watched
    /// end.
    watched: RefCell<HashMap<String, Option<WatchedTime>>>,
}

/// When the inputs of a device that bear on an `eol_os` match were last
/// seen: the latest time of each sort, `None` if there is none.
#[derive(Clone, Copy, Debug, Default)]
struct Evidence {
    /// The inputs that give the deciding value.
    deciding: Option<i64>,
    /// The user agents that give the OS name.
    user_agent: Option<i64>,
    /// The other inputs that give the OS name.
    other: Option<i64>,
    /// The Windows 10 user agents.
    windows_10: Option<i64>,
}

impl Evidence {
    /// Returns whether the evidence is good enough for a match, given the
    /// oldest time that is recent and whether the device matches by the same
    /// row already.
    fn suffices(self, recent_from: i64, same_row: bool) -> bool {
        let is_recent = |last: Option<i64>| last.is_some_and(|last| last >= recent_from);
        let is_windows_10 = is_recent(self.windows_10);
        if same_row {
            let only_user_agents = self.user_agent.is_some() && self.other.is_none();
            !(only_user_agents && is_windows_10)
        } else {
            is_recent(self.deciding) && (is_recent(self.other) || !is_windows_10)
        }
    }
}

/// Returns the value of `field` if its grade is at least `floor` or it has
/// none. A field in conflict has no value.
fn sure<T>(field: &DaiInferredField<T>, floor: DaiGradeFloor) -> Option<&DaiInferredValue<T>> {
    field.inferred.as_ref().filter(|inferred| {
        inferred
            .grade
            .is_none_or(|grade| grade >= floor.confidence())
    })
}

impl<'r, 'd, R: DaiRead + ?Sized> Judge<'r, 'd, R> {
    pub(super) fn new(dai: &'r Dai<'d>, reader: &'r R, run: &'r Run) -> Self {
        Self {
            dai,
            reader,
            run,
            sites: OnceCell::new(),
            active_sites: OnceCell::new(),
            undecided: OnceCell::new(),
            endpoint_devices: RefCell::new(HashMap::new()),
            network_sites: OnceCell::new(),
            evidence_sites: OnceCell::new(),
            watched: RefCell::new(HashMap::new()),
        }
    }

    /// Judges `subject`, whose stored match of `check` is `stored`.
    pub(super) fn judge(
        &self,
        check: DaiDeviceCheck,
        subject: &Subject,
        stored: Option<&MatchRow>,
    ) -> Result<Outcome> {
        let row = &subject.row;
        if row.activity != Activity::Active || row.verdict == Verdict::Ignored {
            return Ok(Outcome::NoMatch);
        }
        let stored = stored.map(|stored| &stored.reason);
        match check {
            DaiDeviceCheck::EolOs => self.eol_os(subject, stored),
            DaiDeviceCheck::EndpointMissing => self.endpoint_missing(subject, stored),
            DaiDeviceCheck::CriticalWithoutOwner => {
                let matches =
                    row.criticality == Some(DaiCriticality::Critical) && row.owner.is_none();
                Ok(if matches {
                    Outcome::Match(DaiCheckReason::CriticalWithoutOwner)
                } else {
                    Outcome::NoMatch
                })
            }
            DaiDeviceCheck::MobileInServerRange => self.mobile_in_server_range(subject, stored),
            // No device matches it; see `account_match`.
            DaiDeviceCheck::PrivilegedGroupAdded => Ok(Outcome::NoMatch),
            DaiDeviceCheck::DeviceSilent => self.device_silent(subject, stored),
        }
    }

    fn classification<'s>(&self, subject: &'s Subject) -> Result<&'s DaiDeviceClassification> {
        if let Some(classification) = subject.classification.get() {
            return Ok(classification);
        }
        let read = self
            .dai
            .classification_in(self.reader, self.run.customer, subject.device)?;
        Ok(subject.classification.get_or_init(|| read))
    }

    // ---- eol_os ----

    fn eol_os(&self, subject: &Subject, stored: Option<&DaiCheckReason>) -> Result<Outcome> {
        let floor = self.run.settings.checks.eol_os.grade_floor;
        let classification = self.classification(subject)?;
        let name = sure(&classification.os_name, floor);
        if name.is_none() && sure(&classification.os_family, floor).is_none() {
            return Ok(Outcome::NotJudged(DaiNotJudgedReason::OsUnknown));
        }
        let version = sure(&classification.os_version, floor);
        let tables = self.run.matcher.tables();
        let found = name.and_then(|name| {
            let version = version.map(|version| version.value.as_str());
            Some((name, tables.os_eol(&name.value, version)?))
        });
        let Some((name, row)) = found else {
            return Ok(Outcome::NotJudged(DaiNotJudgedReason::VersionUnknown));
        };
        let now = jiff::Timestamp::from_nanosecond(i128::from(self.run.now))
            .context("the time of the evaluation is out of range")?;
        let today = Offset::UTC.to_datetime(now).date();
        if row.eol > today {
            return Ok(Outcome::NoMatch);
        }
        // The row found by a version has that of the device.
        let deciding = version
            .filter(|_| row.os_version.is_some())
            .map_or(name.origin, |version| version.origin);
        let same_row = matches!(
            stored,
            Some(DaiCheckReason::EolOs { os_name, os_version, .. })
                if *os_name == name.value && *os_version == row.os_version
        );
        let suffices = match deciding {
            DaiInferenceOrigin::DeviceOperator | DaiInferenceOrigin::FingerprintOperator => true,
            DaiInferenceOrigin::SelfReport => {
                same_row || self.is_self_report_usable(classification.self_report)?
            }
            DaiInferenceOrigin::Pack => self
                .os_evidence(subject, &name.value, row.os_version.as_deref(), floor)?
                .suffices(self.run.now.saturating_sub(RECENT), same_row),
        };
        if !suffices {
            return Ok(Outcome::NotJudged(DaiNotJudgedReason::VersionUnknown));
        }
        Ok(Outcome::Match(DaiCheckReason::EolOs {
            os_name: name.value.clone(),
            os_version: row.os_version.clone(),
            eol: row.eol,
        }))
    }

    /// Returns whether the os table of `endpoint`, whose self-report a device
    /// was computed with, is still usable.
    fn is_self_report_usable(&self, endpoint: Option<Uuid>) -> Result<bool> {
        let Some(endpoint) = endpoint else {
            return Ok(false);
        };
        let id = DaiHostTableId {
            endpoint,
            table: DaiHostTable::Os,
        };
        self.dai
            .is_table_usable(self.reader, self.run.customer, id, self.run.now)
    }

    /// Matches the input rows of `subject` against the applied pack again,
    /// for the OS `name` and, if the row found is of a version, `version`.
    fn os_evidence(
        &self,
        subject: &Subject,
        name: &str,
        version: Option<&str>,
        floor: DaiGradeFloor,
    ) -> Result<Evidence> {
        let (dai, reader, customer) = (self.dai, self.reader, self.run.customer);
        let matcher = &self.run.matcher;
        let floor = floor.confidence();
        let mut evidence = Evidence::default();
        let mut add = |input: &DeviceInputs<'_>, last_seen: i64, is_user_agent: bool| {
            if !input.gives_os(name, None, floor) {
                return;
            }
            let last_seen = Some(last_seen);
            let given = if is_user_agent {
                &mut evidence.user_agent
            } else {
                &mut evidence.other
            };
            *given = last_seen.max(*given);
            if input.gives_os(name, version, floor) {
                evidence.deciding = last_seen.max(evidence.deciding);
            }
        };
        for id in &subject.row.identifiers {
            if id.kind != IdentifierKind::Mac {
                continue;
            }
            let prefix = fingerprint_prefix(customer, &id.value);
            for (_, value) in Dai::scan(&dai.fingerprints, reader, &prefix)? {
                let row: ObservedRow = crate::tables::deserialize(&value)?;
                let mut input = matcher.inputs();
                input.add_body(&row.body);
                add(&input, row.last_seen, false);
            }
        }
        let prefix = device_prefix(customer, subject.device);
        for (_, value) in Dai::scan(&dai.attributes, reader, &prefix)? {
            let row: AttributeRow = crate::tables::deserialize(&value)?;
            let mut input = matcher.inputs();
            input.add_body(&row.observed.body);
            add(&input, row.observed.last_seen, false);
        }
        let mut windows_10 = None;
        for (key, value) in Dai::scan(&dai.software, reader, &prefix)? {
            let (_, side, source, text) = decode_software_key(&key)?;
            let (side, source) = (side_from_number(side)?, source_from_number(source)?);
            let last_seen = crate::tables::deserialize::<SeenTimes>(&value)?.last_seen;
            let is_user_agent =
                source == DaiSoftwareSource::HttpUserAgent && side == DaiSide::Client;
            let mut input = matcher.inputs();
            input.add_software(side, source, &text);
            add(&input, last_seen, is_user_agent);
            if is_user_agent && matcher.is_windows_10_user_agent(&text) {
                windows_10 = Some(last_seen).max(windows_10);
            }
        }
        evidence.windows_10 = windows_10;
        Ok(evidence)
    }

    // ---- endpoint_missing ----

    /// Judges `subject` by the steps that
    /// [`DaiDeviceCheck::EndpointMissing`] lists.
    fn endpoint_missing(
        &self,
        subject: &Subject,
        stored: Option<&DaiCheckReason>,
    ) -> Result<Outcome> {
        let settings = &self.run.settings.checks.endpoint_missing;
        let now = self.run.now;
        let from = now.saturating_sub(i64::from(settings.days) * DAY);
        let row = &subject.row;
        if row.created > from || row.last_seen.is_none_or(|last| last < from) {
            return Ok(Outcome::NoMatch);
        }
        let classification = self.classification(subject)?;
        let family = sure(&classification.os_family, settings.grade_floor).map(|v| v.value);
        let device_type = sure(&classification.device_type, settings.grade_floor).map(|v| v.value);
        if !matches!(
            family,
            Some(DaiOsFamily::Windows | DaiOsFamily::Linux | DaiOsFamily::Macos)
        ) || !matches!(
            device_type,
            None | Some(DaiDeviceType::Workstation | DaiDeviceType::Server)
        ) {
            return Ok(Outcome::NoMatch);
        }

        if self.is_reported_since(row, from)? {
            return Ok(Outcome::NoMatch);
        }
        if self.undecided_devices()?.contains(&subject.device) {
            return Ok(Outcome::NotJudged(DaiNotJudgedReason::EndpointUndecided));
        }

        // The times within the period, both ends included, at which the
        // device held each address.
        let mut held: BTreeMap<IpAddr, Vec<(i64, i64)>> = BTreeMap::new();
        for (_, ip) in &row.fixed_ips {
            held.entry(*ip).or_default().push((from, now));
        }
        for (_, ip, start, binding) in
            self.dai
                .device_bindings_in(self.reader, self.run.customer, subject.device)?
        {
            let first = start.max(from);
            // A binding is not in effect at its end any more.
            let last = binding.effective_end().saturating_sub(1).min(now);
            if first <= last {
                held.entry(ip).or_default().push((first, last));
            }
        }
        let mut ambiguous = false;
        for (ip, spans) in held {
            let (unlinked, others) = self.reports_of_others(subject.device, ip, &spans)?;
            if unlinked {
                if self.active_sites()?.get(&ip).is_none_or(|sites| *sites < 2) {
                    return Ok(Outcome::NoMatch);
                }
                ambiguous = true;
            }
            for (report, shared) in others {
                // One of them is enough.
                ambiguous = ambiguous || !self.is_site_decided(&report, shared)?;
            }
        }
        Ok(if ambiguous {
            Outcome::NotJudged(DaiNotJudgedReason::SiteAmbiguous)
        } else {
            Outcome::Match(match stored {
                // The period stays that of the first match.
                Some(reason @ DaiCheckReason::EndpointMissing { .. }) => reason.clone(),
                _ => DaiCheckReason::EndpointMissing { from, to: now },
            })
        })
    }

    /// Returns whether an endpoint of the device of `row` sent its latest status
    /// report at or after `from`.
    fn is_reported_since(&self, row: &DeviceRow, from: i64) -> Result<bool> {
        for endpoint in row.endpoints()? {
            let key = endpoint_key(self.run.customer, endpoint);
            let report: Option<ReportRow> =
                Dai::value_in(self.reader, &self.dai.endpoint_reports, &key)?;
            if report.is_some_and(|report| report.received_at >= from) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the devices of the pairs that wait to be merged and of the open
    /// duplicate candidates an endpoint raised.
    fn undecided_devices(&self) -> Result<&BTreeSet<Uuid>> {
        if let Some(devices) = self.undecided.get() {
            return Ok(devices);
        }
        let queued = self.dai.queued_pairs(self.reader, self.run.customer)?;
        let open = self
            .dai
            .open_endpoint_pairs(self.reader, self.run.customer)?;
        let pairs = queued.into_iter().map(|(_, pair)| pair).chain(open);
        let devices = pairs.flat_map(DevicePair::devices).collect();
        Ok(self.undecided.get_or_init(|| devices))
    }

    /// Returns the device `endpoint` has now, or `None` if it has none.
    fn device_of(&self, endpoint: Uuid) -> Result<Option<Uuid>> {
        if let Some(device) = self.endpoint_devices.borrow().get(&endpoint) {
            return Ok(*device);
        }
        let key = identifier_key(self.run.customer, &Identifier::endpoint(endpoint));
        let row: Option<IdentifierRow> = Dai::value_in(self.reader, &self.dai.identifiers, &key)?;
        let device = row.and_then(|row| row.device);
        self.endpoint_devices.borrow_mut().insert(endpoint, device);
        Ok(device)
    }

    /// Returns what endpoints that are not on `device` reported `ip` within one of
    /// `spans`, with the margin of the history: whether one without a device did, and
    /// the periods of those of other devices, each with the time it shares with the
    /// span. If only the margin has the two meet, that is the time between them.
    fn reports_of_others(
        &self,
        device: Uuid,
        ip: IpAddr,
        spans: &[(i64, i64)],
    ) -> Result<(bool, Vec<OtherReport>)> {
        let mut unlinked = false;
        let mut others = Vec::new();
        let prefix = SentaEndpointIpHistory::address_prefix(self.run.customer, ip);
        for (key, value) in Dai::scan(&self.dai.endpoint_ip_history, self.reader, &prefix)? {
            let period = SentaEndpointIpHistory::decode_row(&key, &value)?;
            for &(first, last) in spans {
                if !period.overlaps(first, last) {
                    continue;
                }
                match self.device_of(period.endpoint_id)? {
                    None => unlinked = true,
                    Some(other) if other == device => {}
                    Some(_) => {
                        let (a, b) = (first.max(period.first_seen), last.min(period.last_seen));
                        others.push((period.clone(), (a.min(b), a.max(b))));
                    }
                }
            }
        }
        Ok((unlinked, others))
    }

    /// Returns whether the site is decided of the address that an endpoint reported in
    /// the period `report`, of which `shared` is the time in question: the customer has
    /// one site in use, the network-to-site table gives one for the endpoint now, or a
    /// stored report of the endpoint overlaps that time, with the margin of the history.
    fn is_site_decided(
        &self,
        report: &SentaEndpointIpHistory,
        (first, last): (i64, i64),
    ) -> Result<bool> {
        let (endpoint, ip) = (report.endpoint_id, report.ip);
        if self.run.has_single_site {
            return Ok(true);
        }
        if self.network_sites()?.site_of(endpoint, ip).is_some() {
            return Ok(true);
        }
        for site in self.evidence_sites()? {
            let is_stored = self
                .dai
                .report_rows(self.reader, (self.run.customer, site, ip))?
                .into_iter()
                .filter(|row| row.endpoint == endpoint)
                .any(|row| {
                    let stored = SentaEndpointIpHistory {
                        first_seen: row.first,
                        last_seen: row.last,
                        ..report.clone()
                    };
                    stored.overlaps(first, last)
                });
            if is_stored {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn network_sites(&self) -> Result<&DaiNetworkSites> {
        if let Some(table) = self.network_sites.get() {
            return Ok(table);
        }
        let table = self.dai.network_sites_in(self.reader, self.run.customer)?;
        Ok(self.network_sites.get_or_init(|| table))
    }

    fn evidence_sites(&self) -> Result<&[String]> {
        if let Some(sites) = self.evidence_sites.get() {
            return Ok(sites);
        }
        let sites = Dai::sites_of_rows(self.reader, &self.dai.host_evidence, self.run.customer)?;
        Ok(self.evidence_sites.get_or_init(|| sites))
    }

    /// Returns the number of sites each address of the customer was active
    /// at in the last 30 days.
    fn active_sites(&self) -> Result<&HashMap<IpAddr, usize>> {
        if let Some(sites) = self.active_sites.get() {
            return Ok(sites);
        }
        let recent_from = self.run.now.saturating_sub(RECENT);
        let mut sites = HashMap::new();
        let prefix = customer_key(self.run.customer);
        for (key, value) in Dai::scan(&self.dai.ip_activity, self.reader, &prefix)? {
            let activity: ActivityRow = crate::tables::deserialize(&value)?;
            if activity.last_seen >= recent_from {
                // One row per address and site.
                let (_, _, ip) = decode_address_key(&key)?;
                *sites.entry(ip).or_default() += 1;
            }
        }
        Ok(self.active_sites.get_or_init(|| sites))
    }

    // ---- mobile_in_server_range ----

    fn mobile_in_server_range(
        &self,
        subject: &Subject,
        stored: Option<&DaiCheckReason>,
    ) -> Result<Outcome> {
        let settings = &self.run.settings.checks.mobile_in_server_range;
        if settings.ranges.is_empty() {
            return Ok(Outcome::NoMatch);
        }
        let device_type = &self.classification(subject)?.device_type;
        if sure(device_type, settings.grade_floor).map(|v| v.value) != Some(DaiDeviceType::Mobile) {
            return Ok(Outcome::NoMatch);
        }
        let sites = self.sites()?;
        let bindings =
            self.dai
                .device_bindings_in(self.reader, self.run.customer, subject.device)?;
        let mut found = Vec::new();
        for current in current_ips(&bindings, self.run.now) {
            for range in &settings.ranges {
                if range.site == current.site
                    && range.network.contains(&current.ip)
                    && sites.contains(&range.site)
                {
                    found.push(DaiCheckReason::MobileInServerRange {
                        site: current.site.clone(),
                        ip: current.ip,
                        network: range.network,
                    });
                }
            }
        }
        // The stored address and range stay while they match; then the
        // stored address in another range.
        let same_address = |reason: &DaiCheckReason| {
            matches!(
                (reason, stored),
                (
                    DaiCheckReason::MobileInServerRange { site, ip, .. },
                    Some(DaiCheckReason::MobileInServerRange { site: old_site, ip: old_ip, .. }),
                ) if site == old_site && ip == old_ip
            )
        };
        let index = found
            .iter()
            .position(|reason| Some(reason) == stored)
            .or_else(|| found.iter().position(same_address))
            .unwrap_or_default();
        Ok(if index < found.len() {
            Outcome::Match(found.swap_remove(index))
        } else {
            Outcome::NoMatch
        })
    }

    fn sites(&self) -> Result<&BTreeSet<String>> {
        if let Some(sites) = self.sites.get() {
            return Ok(sites);
        }
        let sites = self.dai.sites_in(self.reader, self.run.customer)?;
        Ok(self
            .sites
            .get_or_init(|| sites.into_iter().map(|site| site.token).collect()))
    }
}

impl Dai<'_> {
    /// Returns whether an endpoint of the customer reported an address in
    /// the 30 days before `now`.
    pub(super) fn has_recent_endpoint_history(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        now: i64,
    ) -> Result<bool> {
        let recent_from = now.saturating_sub(RECENT);
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(customer_key(customer)));
        for entry in reader.iter_rows(
            &self.endpoint_ip_history,
            opts,
            rocksdb::IteratorMode::Start,
        ) {
            let (key, value) = entry.context("cannot read the endpoint IP history")?;
            if SentaEndpointIpHistory::decode_row(&key, &value)?.last_seen >= recent_from {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
