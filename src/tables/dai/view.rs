//! The state the DAI reads answer from: one customer's configuration, its
//! sensors' collection state and the evidence gap rules, read from one
//! database snapshot.
//!
//! Core DAI transactions take no snapshot, so their reads can see writes
//! committed between them. Every read here instead uses one [`Snapshot`],
//! taken directly from the database or from an active query transaction,
//! and so answers from one consistent state.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result};
use review_protocol::types::DaiObservationKind;
use rocksdb::{Direction, IteratorMode};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::{
    Assignment, Dai, DaiRead, DaiSettings, DaiSite, DaiSitesInUse, KINDS, KeyReader, KeyWriter,
    Map, RawRow, SensorSite, SensorState, Snapshot,
    cursor::{CursorRow, DAY, pair_key},
    customer_key, decode_sensor_site_key,
    device::{AliasRow, BindingRow, address_key, alias_key, decode_binding_key, device_key},
    host::{after_prefix, within},
    lost_sensor::Departure,
    observation::{GapRow, decode_gap_key},
    sensor_key,
    sensor_owner::SensorOwners,
};
use crate::{ChannelMember, HostNetworkGroup, OwnedNetworkTable, tables::node::SensorNames};

/// The observation kinds whose collection always decides an evidence gap:
/// O1 and O4.
const EVIDENCE_KINDS: [DaiObservationKind; 2] =
    [DaiObservationKind::DhcpLease, DaiObservationKind::Kerberos];
/// The settable observation kinds whose collection decides an evidence gap
/// while the customer has them on: O20, O27 and O31.
const SETTABLE_EVIDENCE_KINDS: [DaiObservationKind; 3] = [
    DaiObservationKind::ArpPair,
    DaiObservationKind::RadiusSession,
    DaiObservationKind::Dhcpv6Lease,
];

/// Returns the observation kinds whose collection decides an evidence gap
/// for a customer with `settings`, in the order of their numbers: O1 and O4,
/// and each of O20, O27 and O31 the customer has on.
///
/// O5 and O37 are none of them. How far their collection lags, or whether there
/// ever was any, says nothing of an answer: an O5 opens, extends and closes no
/// binding.
pub(super) fn gap_kinds(settings: &DaiSettings) -> Vec<DaiObservationKind> {
    let mut kinds: Vec<DaiObservationKind> = EVIDENCE_KINDS
        .into_iter()
        .chain(
            SETTABLE_EVIDENCE_KINDS
                .into_iter()
                .filter(|kind| settings.is_kind_enabled(*kind)),
        )
        .collect();
    kinds.sort_unstable_by_key(|kind| super::kind_number(*kind));
    kinds
}

/// Returns the observation kinds whose latest receipt the collection status of
/// a customer with `settings` lists, in the order of their numbers: the
/// [`gap_kinds`] and O5.
pub(super) fn receipt_kinds(settings: &DaiSettings) -> Vec<DaiObservationKind> {
    let mut kinds = gap_kinds(settings);
    kinds.push(DaiObservationKind::Ntlm);
    kinds.sort_unstable_by_key(|kind| super::kind_number(*kind));
    kinds
}

/// How recent a sensor's last received record time must be for the sensor
/// to count toward its site's compared time: 24 hours, ending at "now"; a
/// time after "now" is not recent.
const QUIET_AFTER: i64 = DAY;

/// Returns whether a sensor with the last received record time `last` is recent
/// at `now`, by [`QUIET_AFTER`]. One that is not is quiet.
pub(super) fn is_recent(last: Option<i64>, now: i64) -> bool {
    last.is_some_and(|last| (now.saturating_sub(QUIET_AFTER)..=now).contains(&last))
}

/// The value of a sensor that set its compared time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DaiComparedValue {
    /// The cursor of the sensor's pair of the kind.
    Cursor(DaiObservationKind),
    /// The earliest pending slot start of the sensor's pair of the kind.
    EarliestPending(DaiObservationKind),
    /// The sensor's last received record time.
    LastRecordTime,
    /// The sensor's resolver point: the point up to which resolution has
    /// processed its pending observations.
    ResolverPoint,
}

/// A compared time: the time, the sensor whose value set it and which value
/// that was.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Compared {
    pub(super) sensor: String,
    pub(super) value: DaiComparedValue,
    pub(super) time: i64,
}

/// A sensor's collection state, as the evidence gap and the collection
/// status read it.
#[derive(Clone, Debug, Default)]
pub(super) struct SensorCollection {
    /// Its last received record time.
    pub(super) last_record_time: Option<i64>,
    /// The cursor of each kind the customer has on with a cursor row, in
    /// kind order.
    pub(super) cursors: Vec<(DaiObservationKind, i64)>,
    /// The pairs of the gap kinds (see [`gap_kinds`]) with a cursor row whose
    /// first send has not finished, in kind order.
    pub(super) unsent: Vec<DaiObservationKind>,
    /// Its compared time, the earliest of its values, or `None` if none of
    /// its pairs of the gap kinds is included.
    pub(super) compared: Option<(i64, DaiComparedValue)>,
}

/// A gap of a customer: a range a (sensor, kind) skipped by the catch-up limit, or
/// had not delivered when the customer lost the sensor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Gap {
    pub(super) sensor: String,
    pub(super) kind: DaiObservationKind,
    pub(super) start: i64,
    pub(super) end: i64,
    /// The sites it counts at, or `None` for every site of the sensor then.
    sites: Option<BTreeSet<String>>,
    /// Whether it is of a time in which the customer had the sensor and that is
    /// over. It counts then wherever the sensor is now.
    pub(super) is_past: bool,
}

/// When a sensor that belongs to a customer now counts as its sensor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Known {
    /// Since when it is the customer's; `i64::MIN` if it was never another's.
    since: i64,
    /// Until when it counts, for a sensor that no node gives and that no site lists
    /// or has a channel of any more: the time its last channel left its site or
    /// that of the last removal of its node, whichever is later.
    until: Option<i64>,
    /// Whether `until` is the time of the removal of its node.
    is_removed: bool,
}

impl Known {
    /// Returns whether the sensor counts at `time`.
    fn contains(self, time: i64) -> bool {
        self.since <= time && self.until.is_none_or(|until| time < until)
    }
}

/// How a site's compared time at a time was chosen.
#[derive(Debug, Default)]
pub(super) struct SiteSelection {
    /// The compared time, or `None` if no sensor considered has one.
    pub(super) compared: Option<Compared>,
    /// The sensors of the site left out by the 24-hour rule, in name order.
    pub(super) quiet: Vec<String>,
}

/// One customer's DAI configuration and sensors, as one snapshot holds
/// them.
pub(super) struct CustomerView {
    pub(super) customer: u32,
    pub(super) settings: DaiSettings,
    /// The stored sites, in token order.
    pub(super) sites: Vec<DaiSite>,
    /// The default site's token, if the customer has one.
    pub(super) default_site: Option<String>,
    /// Whether the customer is multi-site; see [`sites_in_use`].
    pub(super) multi_site: bool,
    /// The one site in use of a customer that is not multi-site.
    pub(super) single_site: Option<String>,
    /// The sensors that belong to the customer now, each with the time it counts
    /// for: every customer sensor of the customer (a name the node table gives for
    /// this customer only), every sensor its sites list, every sensor a channel of
    /// its sites names, and, for the time before, every sensor one named before and
    /// every sensor whose node was removed.
    ///
    /// A sensor that belongs to another customer now, as `owners` tells, is none
    /// of them, whatever the sites and channels name. Of the time before a sensor
    /// was lost only the stored gaps and the `departures` count.
    ///
    /// The customer's storage sensors are left out, even if a site lists them:
    /// they send no traffic records, so they take no part in the evidence gap,
    /// the active query targets and the collection status, which read this.
    /// `multi_site`, `single_site` and `histories` count them.
    sensors: BTreeMap<String, Known>,
    /// The customer's storage sensors.
    storage: BTreeSet<String>,
    /// Whose each sensor is now.
    owners: SensorOwners,
    /// The times in which the customer had a sensor it lost, in the order of
    /// their end.
    pub(super) departures: Vec<Departure>,
    /// The groups of the customer's internal networks.
    pub(super) internal: Vec<HostNetworkGroup>,
    /// The customer's `dai sensor site history` rows of each sensor that has
    /// any, a current sensor or not, each with its effective time, in time
    /// order.
    histories: BTreeMap<String, Vec<(i64, SensorSite)>>,
}

impl CustomerView {
    /// Returns whether `token` is one of the customer's stored sites.
    pub(super) fn has_site(&self, token: &str) -> bool {
        self.sites.iter().any(|site| site.token == token)
    }

    /// Returns the latest history row of `sensor` effective at or before
    /// `time`.
    fn row_at(&self, sensor: &str, time: i64) -> Option<&SensorSite> {
        self.histories
            .get(sensor)?
            .iter()
            .take_while(|(effective, _)| *effective <= time)
            .last()
            .map(|(_, row)| row)
    }

    /// Returns the site `sensor` itself was in at the time `time`: the site of
    /// its latest history row effective at or before `time`, else the default
    /// site, as `Dai::sensor_site` gives it.
    pub(super) fn site_at(&self, sensor: &str, time: i64) -> Option<&str> {
        self.row_at(sensor, time)
            .map(|row| row.site.as_str())
            .or(self.default_site.as_deref())
    }

    /// Returns the sites of `sensor`, its own and those of its listed channels,
    /// over the closed window `[from, to]`, or `None` if it has no site at
    /// `from`. Equal endpoints name one time.
    pub(super) fn sites_during(&self, sensor: &str, from: i64, to: i64) -> Option<BTreeSet<&str>> {
        self.assigned_during(sensor, (from, to), SensorSite::sites)
    }

    /// Returns the sites of `channel` over the closed window `[from, to]`, or
    /// `None` if it has no site at `from`. Equal endpoints name one time.
    ///
    /// At a time it is the site `Dai::channel_site` gives.
    pub(super) fn channel_sites_during(
        &self,
        channel: &ChannelMember,
        from: i64,
        to: i64,
    ) -> Option<BTreeSet<&str>> {
        self.assigned_during(&channel.sensor, (from, to), |row| {
            std::iter::once(row.channel_site(&channel.input_port, channel.channel_vlan))
        })
    }

    /// Returns the sites `sites_of` takes from the history row of `sensor` in
    /// effect at `from`, the default site if there is none, and from each row
    /// that took effect in `(from, to]`. Returns `None` if there is neither a
    /// row at `from` nor a default site.
    fn assigned_during<'a, I: Iterator<Item = &'a str>>(
        &'a self,
        sensor: &str,
        (from, to): (i64, i64),
        sites_of: impl Fn(&'a SensorSite) -> I,
    ) -> Option<BTreeSet<&'a str>> {
        let mut sites = match self.row_at(sensor, from) {
            Some(row) => sites_of(row).collect(),
            None => BTreeSet::from([self.default_site.as_deref()?]),
        };
        if let Some(rows) = self.histories.get(sensor) {
            sites.extend(
                rows.iter()
                    .filter(|(effective, _)| *effective > from && *effective <= to)
                    .flat_map(|(_, row)| sites_of(row)),
            );
        }
        Some(sites)
    }

    /// Returns the customer's sensors, whatever time they count for, in name
    /// order. A storage sensor is none of them.
    pub(super) fn sensors(&self) -> impl Iterator<Item = &str> {
        self.sensors.keys().map(String::as_str)
    }

    /// Returns whether `sensor` is a sensor of the customer, whatever time it
    /// counts for. A storage sensor is none.
    pub(super) fn has_sensor(&self, sensor: &str) -> bool {
        self.sensors.contains_key(sensor)
    }

    /// Returns the time from which `sensor` counts no more because no node gives it
    /// and no site lists it or a channel of it, if so.
    pub(super) fn known_until(&self, sensor: &str) -> Option<i64> {
        self.sensors.get(sensor)?.until
    }

    /// Returns whether `sensor` counts as a sensor of the customer at `time`.
    pub(super) fn is_known_at(&self, sensor: &str, time: i64) -> bool {
        self.sensors
            .get(sensor)
            .is_some_and(|known| known.contains(time))
    }

    /// Returns whether `time` is one in which the customer had `sensor` and that is
    /// over: `sensor` is not the customer's now, or was another's since.
    fn is_past(&self, sensor: &str, time: i64) -> bool {
        !self.owners.belongs_to(sensor, self.customer) || time < self.owners.since(sensor)
    }

    /// Returns whether a row of the customer about `sensor` at `time` is left out
    /// because `sensor` is a storage sensor: one it is now, and has been the
    /// customer's since that time.
    pub(super) fn is_storage_at(&self, sensor: &str, time: i64) -> bool {
        self.storage.contains(sensor) && !self.is_past(sensor, time)
    }

    /// Returns whether a sensor assigned as `row` says, or to the default site
    /// if there is none, belongs to `site`: its own site is `site`, or a
    /// channel of it is in `site`.
    fn belongs(&self, row: Option<&SensorSite>, site: &str) -> bool {
        match row {
            Some(row) => row.sites().any(|token| token == site),
            None => self.default_site.as_deref() == Some(site),
        }
    }

    /// Returns whether `sensor` belonged to `site`, by its own site or by a
    /// channel, at some time of `[from, to)` it counts for.
    pub(super) fn in_site_during(&self, sensor: &str, site: &str, from: i64, to: i64) -> bool {
        self.sensors.get(sensor).is_some_and(|known| {
            let to = known.until.map_or(to, |until| to.min(until));
            self.assigned_to_during(sensor, site, from.max(known.since), to)
        })
    }

    /// Returns whether `gap` counts at `site` at some time of `[from, to)`: whether
    /// its sensor belonged to the site then, and it doesn't name other sites only.
    pub(super) fn gap_in_site_during(&self, gap: &Gap, site: &str, from: i64, to: i64) -> bool {
        if gap
            .sites
            .as_ref()
            .is_some_and(|sites| !sites.contains(site))
        {
            return false;
        }
        if gap.is_past {
            self.assigned_to_during(&gap.sensor, site, from, to)
        } else {
            self.in_site_during(&gap.sensor, site, from, to)
        }
    }

    /// Returns the times of `(from, to)` at which the sensors of a site can change:
    /// each start of an assignment, and each start and end of the time a sensor
    /// counts for.
    pub(super) fn changes_between(&self, from: i64, to: i64) -> BTreeSet<i64> {
        let assignments = self.histories.values().flatten().map(|(time, _)| *time);
        let sensors = self
            .sensors
            .values()
            .flat_map(|known| [Some(known.since), known.until])
            .flatten();
        let departures = self
            .departures
            .iter()
            .flat_map(|departure| [departure.since, departure.until]);
        assignments
            .chain(sensors)
            .chain(departures)
            .filter(|time| from < *time && *time < to)
            .collect()
    }

    /// Returns whether `departure` is of a sensor that the customer had at `time`
    /// and that belonged to `site` then.
    pub(super) fn had_in_site(&self, departure: &Departure, site: &str, time: i64) -> bool {
        (departure.since..departure.until).contains(&time)
            && self.belongs(self.row_at(&departure.sensor, time), site)
    }

    /// Returns whether `sensor` was assigned to `site`, by its own site or by a
    /// channel, at some time of `[from, to)`, whether or not it was the customer's.
    pub(super) fn assigned_to_during(&self, sensor: &str, site: &str, from: i64, to: i64) -> bool {
        if from >= to {
            return false;
        }
        if self.belongs(self.row_at(sensor, from), site) {
            return true;
        }
        self.histories.get(sensor).is_some_and(|rows| {
            rows.iter().any(|(effective, row)| {
                *effective > from && *effective < to && self.belongs(Some(row), site)
            })
        })
    }

    /// Returns the endpoint id `name`, an entry of a resolve item's sensors,
    /// is, or `None` if it does not have the form of a UUID or names a sensor
    /// of the customer: one it has now, or one with site history. A storage
    /// sensor is no exception, nor is one that is another customer's now: the
    /// name of a node's sensor is never a UUID.
    pub(super) fn endpoint_named(&self, name: &str) -> Option<Uuid> {
        let sensor = self.has_sensor(name) || self.histories.contains_key(name);
        (!sensor).then(|| Uuid::parse_str(name).ok()).flatten()
    }

    /// Returns whether `ip` lies in one of the customer's internal networks.
    pub(super) fn is_internal(&self, ip: IpAddr) -> bool {
        self.internal.iter().any(|group| group.contains(ip))
    }

    /// Returns the sensors that belong to `site` at `time`, by their own site
    /// or by a channel, in name order. A sensor can belong to several sites. A
    /// storage sensor belongs to none here.
    pub(super) fn sensors_in(&self, site: &str, time: i64) -> impl Iterator<Item = &str> {
        self.sensors
            .iter()
            .filter(move |(sensor, known)| {
                known.contains(time) && self.belongs(self.row_at(sensor, time), site)
            })
            .map(|(sensor, _)| sensor.as_str())
    }

    /// Chooses the compared time of `site` at the time `time` among
    /// `collections`, the sensors' collection states, at `now`.
    ///
    /// Of the sensors that belong to `site` at `time`, those whose last
    /// received record time is within [`QUIET_AFTER`] before `now`, and not
    /// after `now`, count, and the earliest of their compared times is the
    /// site's; if none does, the one with the latest last received record time
    /// decides. If a sensor the customer had at `site` at `time`, and lost since,
    /// goes before that one (see [`Departure::precedes`]), the lost one decides, and
    /// what it had not delivered is in its gaps, so the site has no compared time
    /// then.
    pub(super) fn select(
        &self,
        collections: &BTreeMap<String, SensorCollection>,
        site: &str,
        time: i64,
        now: i64,
    ) -> SiteSelection {
        let mut active = Vec::new();
        let mut quiet = Vec::new();
        for sensor in self.sensors_in(site, time) {
            let Some(collection) = collections.get(sensor) else {
                continue;
            };
            if is_recent(collection.last_record_time, now) {
                active.push((sensor, collection));
            } else {
                quiet.push((sensor, collection));
            }
        }
        let compared_of = |(sensor, collection): (&str, &SensorCollection)| {
            collection.compared.map(|(time, value)| Compared {
                sensor: sensor.to_string(),
                value,
                time,
            })
        };
        if active.is_empty() {
            // The quiet sensor with the latest last received record time
            // decides; of two with one time, the one with a compared time,
            // then the earlier compared time.
            let decider = quiet
                .iter()
                .enumerate()
                .max_by_key(|(_, (_, collection))| {
                    (
                        collection.last_record_time,
                        collection.compared.is_some(),
                        std::cmp::Reverse(collection.compared.map(|(time, _)| time)),
                    )
                })
                .map(|(index, _)| index);
            let Some(index) = decider else {
                return SiteSelection::default();
            };
            let last = quiet
                .get(index)
                .and_then(|(_, collection)| collection.last_record_time);
            if self.departures.iter().any(|departure| {
                departure.precedes(last, now) && self.had_in_site(departure, site, time)
            }) {
                return SiteSelection {
                    compared: None,
                    quiet: quiet.into_iter().map(|(s, _)| s.to_string()).collect(),
                };
            }
            let decider = quiet.remove(index);
            return SiteSelection {
                compared: compared_of(decider),
                quiet: quiet.into_iter().map(|(s, _)| s.to_string()).collect(),
            };
        }
        SiteSelection {
            compared: active
                .into_iter()
                .filter_map(compared_of)
                .min_by_key(|compared| compared.time),
            quiet: quiet.into_iter().map(|(s, _)| s.to_string()).collect(),
        }
    }
}

impl Dai<'_> {
    /// Returns the value of `map` stored under `key` as `reader` sees it,
    /// or `None` if there is none.
    pub(super) fn value_in<T: DeserializeOwned>(
        reader: &(impl DaiRead + ?Sized),
        map: &Map<'_>,
        key: &[u8],
    ) -> Result<Option<T>> {
        reader
            .value(map, key)
            .context("cannot read DAI tables")?
            .map(|value| super::super::deserialize(&value))
            .transpose()
    }

    /// Returns up to `limit` rows of `map` whose keys are in the half-open
    /// range `[from, to)` of `range` and that `kept` keeps, in key order, or
    /// in reverse key order if `reverse`.
    pub(super) fn range_where(
        reader: &(impl DaiRead + ?Sized),
        map: &Map<'_>,
        (from, to): (&[u8], &[u8]),
        reverse: bool,
        limit: usize,
        kept: impl Fn(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<Vec<RawRow>> {
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(from.to_vec()..to.to_vec());
        let mode = if reverse {
            IteratorMode::End
        } else {
            IteratorMode::Start
        };
        let mut rows = Vec::new();
        for entry in reader.iter_rows(map, opts, mode) {
            if rows.len() >= limit {
                break;
            }
            let (key, value) = entry.context("cannot read DAI tables")?;
            if kept(&key, &value)? {
                rows.push((key, value));
            }
        }
        Ok(rows)
    }

    /// Returns the customer's configuration and sensors as `snapshot` holds
    /// them.
    pub(super) fn customer_view(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        customer: u32,
    ) -> Result<CustomerView> {
        let names = self
            .nodes()?
            .sensor_names_with_storage_in_snapshot(snapshot, customer)?;
        self.customer_view_with(snapshot, customer, names)
    }

    /// Returns the customer's configuration and sensors as `snapshot` holds
    /// them, where the nodes give the sensor names `names`.
    pub(super) fn customer_view_with(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        customer: u32,
        names: SensorNames,
    ) -> Result<CustomerView> {
        let settings: DaiSettings =
            Self::value_in(snapshot, &self.settings, &customer_key(customer))?.unwrap_or_default();
        let sites = self.sites_in(snapshot, customer)?;
        let default_site = sites
            .iter()
            .find(|site| site.is_default)
            .map(|site| site.token.clone());
        let (multi_site, single_site) =
            sites_in_use(&sites, &counted_sensors(&names.all, &sites, customer));
        let owners = self.sensor_owners_in(snapshot, names.all)?;
        let histories = self.sensor_histories(snapshot, customer)?;
        let listed = sites.iter().flat_map(|site| {
            let of_channels = site.channels.iter().map(|channel| &channel.sensor);
            site.sensors.iter().chain(of_channels).map(String::as_str)
        });
        let mut sensors: BTreeMap<String, Known> = BTreeMap::new();
        for sensor in owners
            .given_to(customer)
            .chain(listed.filter(|sensor| owners.belongs_to(sensor, customer)))
        {
            let known = Known {
                since: owners.since(sensor),
                until: None,
                is_removed: false,
            };
            sensors.insert(sensor.to_string(), known);
        }
        let of_channels = histories.keys().map(String::as_str);
        for sensor in of_channels.chain(owners.left_to(customer)) {
            if sensors.contains_key(sensor) || !owners.belongs_to(sensor, customer) {
                continue;
            }
            let left = histories
                .get(sensor)
                .and_then(|rows| last_channel_end(rows));
            let removed =
                Self::value_in::<SensorState>(snapshot, &self.sensor_state, &sensor_key(sensor))?
                    .and_then(|state| state.removed);
            if let Some(until) = left.max(removed) {
                let known = Known {
                    since: owners.since(sensor),
                    until: Some(until),
                    is_removed: removed > left,
                };
                sensors.insert(sensor.to_string(), known);
            }
        }
        sensors.retain(|sensor, _| !names.storage.contains(sensor));
        let departures = self.departures_in(snapshot, customer)?;
        let internal = OwnedNetworkTable::open(self.db)
            .context("customer network table must be present")?
            .get_with(snapshot, customer)?
            .map_or_else(Vec::new, |set| set.internal_groups());
        Ok(CustomerView {
            customer,
            settings,
            sites,
            default_site,
            multi_site,
            single_site,
            sensors,
            storage: names.storage,
            owners,
            departures,
            internal,
            histories,
        })
    }

    /// Returns the customer's sites in use, as
    /// [`Store::dai_sites_in_use`](crate::Store::dai_sites_in_use) describes.
    pub(crate) fn sites_in_use(&self, customer: u32) -> Result<DaiSitesInUse> {
        self.sites_in_use_in(&self.db.snapshot(), customer)
    }

    /// Returns the customer's sites in use as `snapshot` holds them.
    pub(super) fn sites_in_use_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
    ) -> Result<DaiSitesInUse> {
        let sites = self.sites_in(snapshot, customer)?;
        let names = self.nodes()?.sensor_names_in_snapshot(snapshot)?;
        let (multi_site, single_site) =
            sites_in_use(&sites, &counted_sensors(&names, &sites, customer));
        Ok(DaiSitesInUse {
            multi_site,
            single_site,
        })
    }

    /// Returns the customer's `dai sensor site history` rows as `snapshot`
    /// holds them, by sensor, each with its effective time, in time order.
    ///
    /// It reads the keys of the whole table, which holds one row per change of
    /// a sensor's assignment.
    pub(super) fn sensor_histories(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        customer: u32,
    ) -> Result<BTreeMap<String, Vec<(i64, SensorSite)>>> {
        let mut histories: BTreeMap<String, Vec<_>> = BTreeMap::new();
        let opts = rocksdb::ReadOptions::default();
        for entry in snapshot.iter_rows(&self.sensor_sites, opts, IteratorMode::Start) {
            let (key, value) = entry.context("cannot read DAI sensor site history")?;
            let (sensor, effective, owner) = decode_sensor_site_key(&key)?;
            if owner == customer {
                let row = super::super::deserialize(&value)?;
                histories.entry(sensor).or_default().push((effective, row));
            }
        }
        Ok(histories)
    }

    /// Returns the collection state of each of the customer's sensors as
    /// `snapshot` holds it.
    pub(super) fn collections(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        view: &CustomerView,
    ) -> Result<BTreeMap<String, SensorCollection>> {
        self.collections_of(snapshot, view, view.sensors())
    }

    /// Returns the collection states as [`collections`](Self::collections) does,
    /// for a read of the present: without the sensors that count only for the time
    /// before their node was removed. Nothing waits for what they had not delivered.
    pub(super) fn present_collections(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        view: &CustomerView,
    ) -> Result<BTreeMap<String, SensorCollection>> {
        let present = view.sensors.iter().filter(|(_, known)| !known.is_removed);
        self.collections_of(snapshot, view, present.map(|(sensor, _)| sensor.as_str()))
    }

    fn collections_of<'a>(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        view: &CustomerView,
        sensors: impl Iterator<Item = &'a str>,
    ) -> Result<BTreeMap<String, SensorCollection>> {
        let gap_kinds = gap_kinds(&view.settings);
        sensors
            .map(|sensor| {
                Ok((
                    sensor.to_string(),
                    self.collection(snapshot, sensor, &view.settings, &gap_kinds)?,
                ))
            })
            .collect()
    }

    /// Returns the collection state of `sensor`, of a customer with
    /// `settings` whose gap kinds are `gap_kinds`, as `reader` sees it.
    ///
    /// Its compared time is the earliest of: the cursors of its pairs of the
    /// gap kinds, its last received record time, its resolver point and the
    /// earliest pending slots of its pairs of the gap kinds, leaving out each
    /// pair whose first send has not finished since its cursor row was
    /// created; it has none if no pair is left in. A stored resolver point
    /// of `None` sets no limit; a sensor with none stored takes the earliest
    /// of its earliest pending slots of the kinds the customer has on, and
    /// so does a stored resolver point that only earliest pending slots of
    /// kinds it has off hold back. The cursors and earliest pending slots of
    /// the kinds the customer has off are left out. Pending slots of O5 and O37
    /// count as those of a kind that is off: late O5s and O37s make no gap while
    /// they wait to be applied.
    ///
    /// The pending observations of an earlier customer stay until they are
    /// applied. So a resolver point or an earliest pending slot from before the
    /// border of the sensor's last move to another customer counts as the
    /// border: it tells no time of that customer, and one of the sensor's
    /// customer now can be hidden behind it.
    pub(super) fn collection(
        &self,
        reader: &impl DaiRead,
        sensor: &str,
        settings: &DaiSettings,
        gap_kinds: &[DaiObservationKind],
    ) -> Result<SensorCollection> {
        let state: SensorState =
            Self::value_in(reader, &self.sensor_state, &sensor_key(sensor))?.unwrap_or_default();
        let mut collection = SensorCollection {
            last_record_time: state.last_record_time,
            ..SensorCollection::default()
        };
        let mut earliest_pending = BTreeMap::new();
        // The earliest pending slot of the kinds on, and of the kinds off, O5
        // and O37.
        let mut earliest_on: Option<i64> = None;
        let mut earliest_off: Option<i64> = None;
        let mut included = Vec::new();
        for kind in KINDS {
            let key = pair_key(sensor, kind);
            let enabled = settings.is_kind_enabled(kind);
            if let Some(slot_start) = Self::value_in::<i64>(reader, &self.earliest_pending, &key)? {
                let slot_start = state.not_before_border(slot_start);
                earliest_pending.insert(super::kind_number(kind), (kind, slot_start));
                let holds_back = !matches!(
                    kind,
                    DaiObservationKind::Ntlm | DaiObservationKind::NeighborDiscovery
                );
                let earliest = if enabled && holds_back {
                    &mut earliest_on
                } else {
                    &mut earliest_off
                };
                *earliest = Some(earliest.map_or(slot_start, |e| e.min(slot_start)));
            }
            if !enabled {
                continue;
            }
            let Some(row) = Self::value_in::<CursorRow>(reader, &self.cursors, &key)? else {
                continue;
            };
            collection.cursors.push((kind, row.cursor));
            if gap_kinds.contains(&kind) {
                if row.first_send_finished {
                    included.push((kind, row.cursor));
                } else {
                    collection.unsent.push(kind);
                }
            }
        }
        if included.is_empty() {
            return Ok(collection);
        }
        let stored_point = Self::value_in::<Option<i64>>(
            reader,
            &self.resolver_points,
            &super::device::resolver_point_key(sensor),
        )?
        .map(|point| point.map(|time| state.not_before_border(time)));
        let resolver_point = match stored_point {
            // A stored point that only pending slots of kinds off, of O5 or of O37
            // hold back gives way to the other kinds on: none of them is pending at
            // or before it, and a kind off, O5 or O37 is.
            Some(Some(point))
                if earliest_on.is_none_or(|start| start > point)
                    && earliest_off.is_some_and(|start| start <= point) =>
            {
                earliest_on
            }
            Some(stored) => stored,
            None => earliest_on,
        };
        let mut values: Vec<(i64, DaiComparedValue)> = included
            .iter()
            .map(|(kind, cursor)| (*cursor, DaiComparedValue::Cursor(*kind)))
            .collect();
        values.extend(
            state
                .last_record_time
                .map(|time| (time, DaiComparedValue::LastRecordTime)),
        );
        values.extend(resolver_point.map(|time| (time, DaiComparedValue::ResolverPoint)));
        for (kind, _) in &included {
            if let Some((_, start)) = earliest_pending.get(&super::kind_number(*kind)) {
                values.push((*start, DaiComparedValue::EarliestPending(*kind)));
            }
        }
        // The first of equal values is the one reported.
        collection.compared = values.into_iter().reduce(|earliest, value| {
            if value.0 < earliest.0 {
                value
            } else {
                earliest
            }
        });
        Ok(collection)
    }

    /// Returns the customer's gaps as `snapshot` holds them, ordered by sensor,
    /// kind and start.
    ///
    /// Each is of the customer it was written for. A gap of a time that is over,
    /// before the customer lost the sensor, always counts. One of a sensor that is
    /// the customer's now counts only if the sensor does.
    pub(super) fn customer_gaps(
        &self,
        snapshot: &Snapshot<'_>,
        view: &CustomerView,
    ) -> Result<Vec<Gap>> {
        let mut gaps = Vec::new();
        for (key, value) in Self::scan(&self.sensor_gaps, snapshot, &customer_key(view.customer))? {
            let (sensor, kind, start) = decode_gap_key(&key)?;
            let is_past = view.is_past(&sensor, start);
            if is_past || view.has_sensor(&sensor) {
                let row: GapRow = super::super::deserialize(&value)?;
                gaps.push(Gap {
                    sensor,
                    kind,
                    start,
                    end: row.end,
                    sites: row.sites,
                    is_past,
                });
            }
        }
        Ok(gaps)
    }

    /// Returns the current device the id `device` names as `snapshot` holds
    /// it: the device itself if it has a row, else the current device of its
    /// alias, or `None` if it names no device of the customer.
    pub(super) fn current_device_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<Uuid>> {
        if snapshot
            .value(&self.devices, &device_key(customer, device))
            .context("cannot read DAI devices")?
            .is_some()
        {
            return Ok(Some(device));
        }
        self.alias_in(snapshot, customer, device)
    }

    /// Returns the current device of the alias `device`, or `None` if it is
    /// not one.
    pub(super) fn alias_in(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<Uuid>> {
        let key = alias_key(customer, device);
        let alias = Self::value_in::<AliasRow>(snapshot, &self.aliases, &key)?;
        Ok(alias.map(|alias| alias.current))
    }

    /// Returns `device`, a device id a stored row holds, as the current
    /// device: followed through its alias if it has one, else as it is.
    pub(super) fn current_or_same(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Uuid> {
        Ok(self
            .current_device_in(snapshot, customer, device)?
            .unwrap_or(device))
    }

    /// Returns the site tokens the customer's rows of `map`, keyed by
    /// (customer, site, ...), name as `reader` sees them, in key order.
    ///
    /// It seeks past each site's rows, so it reads one row per site rather
    /// than every row. A site removed from the site table keeps the rows
    /// stored under its token, so they are found here too.
    pub(super) fn sites_of_rows(
        reader: &(impl DaiRead + ?Sized),
        map: &Map<'_>,
        customer: u32,
    ) -> Result<Vec<String>> {
        let prefix = customer_key(customer);
        let mut sites = Vec::new();
        let mut from = Some(prefix.clone());
        while let Some(start) = from {
            let mode = IteratorMode::From(&start, Direction::Forward);
            let Some(entry) = reader.iter_rows(map, within(&prefix), mode).next() else {
                break;
            };
            let (key, _) = entry.context("cannot read DAI tables")?;
            let mut key = KeyReader::new(&key);
            key.u32()?;
            let site = key.str()?;
            from = after_prefix(KeyWriter::default().u32(customer).str(&site).finish());
            sites.push(site);
        }
        Ok(sites)
    }

    /// Returns the bindings of (`customer`, `site`, `ip`) as `reader`
    /// sees them, as (start, row) in start order.
    pub(super) fn address_bindings(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        site: &str,
        ip: IpAddr,
    ) -> Result<Vec<(i64, BindingRow)>> {
        Self::scan(&self.bindings, reader, &address_key(customer, site, ip))?
            .into_iter()
            .map(|(key, value)| {
                let (_, _, _, start) = decode_binding_key(&key)?;
                Ok((start, super::super::deserialize(&value)?))
            })
            .collect()
    }
}

/// Returns the time from which `rows`, the history rows of a sensor in time
/// order, give it no channel any more, or `None` if they never gave it one or
/// still do.
fn last_channel_end(rows: &[(i64, SensorSite)]) -> Option<i64> {
    let last = rows.iter().rposition(|(_, row)| !row.channels.is_empty())?;
    rows.get(last + 1).map(|(end, _)| *end)
}

/// Returns the sensors that count toward the customer's sites in use: every
/// name `names`, the (customer, name) pairs of the node table, gives for the
/// customer and every sensor `sites`, its sites, list.
fn counted_sensors(
    names: &BTreeSet<(u32, String)>,
    sites: &[DaiSite],
    customer: u32,
) -> BTreeSet<String> {
    names
        .iter()
        .filter(|(owner, _)| *owner == customer)
        .map(|(_, name)| name)
        .chain(sites.iter().flat_map(|site| &site.sensors))
        .cloned()
        .collect()
}

/// Returns whether a customer whose sites are `sites` and whose sensors are
/// `sensors` is multi-site, and, if it is not, its one site in use.
///
/// The sites in use are those of `sensors` and those that list a channel. If
/// there is none, the default site is the one in use. `sensors` leaves out a
/// sensor that only a channel names, since its own site does not count.
pub(super) fn sites_in_use(
    sites: &[DaiSite],
    sensors: &BTreeSet<String>,
) -> (bool, Option<String>) {
    let assignment = Assignment::new(sites);
    let in_use: BTreeSet<&str> = sensors
        .iter()
        .map(|sensor| assignment.site(sensor))
        .chain(
            sites
                .iter()
                .filter(|site| !site.channels.is_empty())
                .map(|site| site.token.as_str()),
        )
        .collect();
    if in_use.len() > 1 {
        return (true, None);
    }
    // The default site's token is empty if the customer has none.
    let single_site = in_use.first().copied().unwrap_or(assignment.default);
    (
        false,
        Some(single_site)
            .filter(|site| !site.is_empty())
            .map(str::to_string),
    )
}

/// Returns whether `binding`, starting at `start`, is in effect at `time`:
/// `start <= time` and `time` is before its effective end.
pub(super) fn in_effect_at(start: i64, binding: &BindingRow, time: i64) -> bool {
    start <= time && time < binding.effective_end()
}

/// Returns the end of `binding` as a read reports it at `now`, and whether
/// it is estimated: a stored end that is not estimated and is its effective
/// end as it is; no end while it has no stored end and its effective end is
/// after `now`; otherwise its effective end, estimated.
pub(super) fn reported_end(binding: &BindingRow, now: i64) -> (Option<i64>, bool) {
    let effective = binding.effective_end();
    match binding.end {
        Some(end) if !binding.end_estimated && end == effective => (Some(end), false),
        None if effective > now => (None, false),
        _ => (Some(effective), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::dai::{ChannelSite, device::Identifier};

    fn binding(end: Option<i64>, estimated: bool, last_strong: i64, inactivity: i64) -> BindingRow {
        BindingRow {
            end,
            device: Uuid::nil(),
            evidence_kind: 1,
            evidence_identifier: Identifier::mac("02:00:00:00:00:01"),
            server_id: None,
            last_strong,
            inactivity,
            end_estimated: estimated,
            exclusion_close: false,
            tentative: false,
            device_by_ndp: false,
            lease_end: None,
            dhcpv6_client: None,
            endpoint: None,
            shared_mac: false,
        }
    }

    #[test]
    fn reported_ends() {
        // Open and still in effect.
        assert_eq!(
            reported_end(&binding(None, false, 10, 10), 15),
            (None, false)
        );
        // Open past its inactivity end, before retention writes it.
        assert_eq!(
            reported_end(&binding(None, false, 10, 10), 25),
            (Some(20), true)
        );
        // Written by retention.
        assert_eq!(
            reported_end(&binding(Some(20), true, 10, 10), 25),
            (Some(20), true)
        );
        // A close earlier than the inactivity end.
        assert_eq!(
            reported_end(&binding(Some(15), false, 10, 10), 25),
            (Some(15), false)
        );
        // A close later than the inactivity end ends at the inactivity end.
        assert_eq!(
            reported_end(&binding(Some(30), false, 10, 10), 35),
            (Some(20), true)
        );
    }

    /// The assignment of a sensor in `site` with a channel in each of
    /// `channels`.
    fn row(site: &str, channels: &[&str]) -> SensorSite {
        SensorSite {
            site: site.to_string(),
            channels: channels
                .iter()
                .map(|site| ChannelSite {
                    input_port: format!("port of {site}"),
                    channel_vlan: None,
                    site: (*site).to_string(),
                })
                .collect(),
        }
    }

    /// The sensors of a view with one that counts in `[since, until)`.
    fn known(since: i64, until: Option<i64>) -> BTreeMap<String, Known> {
        let known = Known {
            since,
            until,
            is_removed: false,
        };
        BTreeMap::from([("s".to_string(), known)])
    }

    #[test]
    fn site_history_reads_like_the_sensor_site_lookup() {
        let mut view = CustomerView {
            customer: 1,
            settings: DaiSettings::default(),
            sites: Vec::new(),
            default_site: Some("default".to_string()),
            multi_site: true,
            single_site: None,
            sensors: known(i64::MIN, None),
            storage: BTreeSet::new(),
            owners: SensorOwners::default(),
            departures: Vec::new(),
            internal: Vec::new(),
            histories: BTreeMap::from([(
                "s".to_string(),
                vec![(10, row("east", &[])), (20, row("west", &["north"]))],
            )]),
        };
        assert_eq!(view.site_at("s", 9), Some("default"));
        assert_eq!(view.site_at("s", 10), Some("east"));
        assert_eq!(view.site_at("s", 25), Some("west"));
        assert_eq!(view.site_at("other", 25), Some("default"));
        assert!(view.in_site_during("s", "east", 0, 11));
        assert!(!view.in_site_during("s", "east", 0, 10));
        assert!(view.in_site_during("s", "west", 15, 21));
        assert!(!view.in_site_during("s", "west", 15, 20));
        assert!(!view.in_site_during("s", "default", 10, 30));
        assert!(view.in_site_during("s", "default", 5, 30));
        // A channel puts the sensor in its site too, but gives it no other
        // site of its own.
        assert!(!view.in_site_during("s", "north", 0, 20));
        assert!(view.in_site_during("s", "north", 0, 21));
        assert!(view.in_site_during("s", "north", 25, 30));
        assert_eq!(view.sensors_in("north", 19).count(), 0);
        for site in ["north", "west"] {
            assert_eq!(view.sensors_in(site, 20).collect::<Vec<_>>(), ["s"]);
        }
        assert_eq!(
            view.sites_during("s", 10, 30),
            Some(BTreeSet::from(["east", "north", "west"]))
        );
        assert_eq!(
            view.sites_during("s", 10, 19),
            Some(BTreeSet::from(["east"]))
        );
        let channel_sites = |sensor: &str, input_port: &str, from, to| {
            let channel = ChannelMember {
                sensor: sensor.to_string(),
                input_port: input_port.to_string(),
                channel_vlan: None,
            };
            view.channel_sites_during(&channel, from, to)
        };
        for (port, from, to, sites) in [
            ("port of north", 20, 20, &["north"][..]),
            ("port of north", 10, 19, &["east"]),
            ("port of north", 10, 20, &["east", "north"]),
            ("port of north", 9, 9, &["default"]),
            ("other port", 10, 20, &["east", "west"]),
        ] {
            let expected = sites.iter().copied().collect();
            assert_eq!(channel_sites("s", port, from, to), Some(expected));
        }
        assert_eq!(
            channel_sites("other", "port of north", 0, 30),
            Some(BTreeSet::from(["default"]))
        );
        // A sensor whose last channel left its site counts before that time
        // only, at its own site too.
        view.sensors = known(i64::MIN, Some(30));
        for site in ["north", "west"] {
            assert_eq!(view.sensors_in(site, 29).collect::<Vec<_>>(), ["s"]);
            assert_eq!(view.sensors_in(site, 30).count(), 0);
            assert!(view.in_site_during("s", site, 29, 40));
            assert!(!view.in_site_during("s", site, 30, 40));
        }
        assert!(view.in_site_during("s", "default", 0, 5));
        // One that came from another customer counts since it came.
        view.sensors = known(22, None);
        for site in ["north", "west"] {
            assert_eq!(view.sensors_in(site, 21).count(), 0);
            assert_eq!(view.sensors_in(site, 22).collect::<Vec<_>>(), ["s"]);
            assert!(!view.in_site_during("s", site, 20, 22));
            assert!(view.in_site_during("s", site, 20, 23));
        }
        assert!(!view.in_site_during("s", "east", 0, 40));
        // A gap of a time that is over counts by the sites alone.
        let mut gap = Gap {
            sensor: "s".to_string(),
            kind: DaiObservationKind::DhcpLease,
            start: 0,
            end: 20,
            sites: None,
            is_past: true,
        };
        assert!(view.gap_in_site_during(&gap, "east", 0, 20));
        gap.sites = Some(BTreeSet::from(["west".to_string()]));
        assert!(!view.gap_in_site_during(&gap, "east", 0, 20));
        assert!(view.gap_in_site_during(&gap, "west", 20, 21));
        gap.sites = None;
        gap.is_past = false;
        assert!(!view.gap_in_site_during(&gap, "east", 0, 20));
    }

    #[test]
    fn the_last_channel_ends_with_the_next_row_without_one() {
        let none = || row("east", &[]);
        let some = || row("east", &["north"]);
        assert_eq!(last_channel_end(&[]), None);
        assert_eq!(last_channel_end(&[(10, none())]), None);
        assert_eq!(last_channel_end(&[(10, none()), (20, some())]), None);
        assert_eq!(
            last_channel_end(&[(10, some()), (20, some()), (30, none()), (40, none())]),
            Some(30)
        );
        assert_eq!(
            last_channel_end(&[(10, some()), (20, none()), (30, some()), (40, none())]),
            Some(40)
        );
    }
}
