//! The collection status of device identification: what each site and
//! sensor has received, what the evidence gap leaves out, the catch-up
//! gaps, the slots of which observations were left out, the daily counters and
//! the number of candidate ranges.

use std::net::IpAddr;

use anyhow::Result;
use review_protocol::types::DaiObservationKind;

use super::{
    Dai, DaiCutSlots, DaiSiteActiveQuery, Snapshot, customer_key,
    observation::{CounterSubject, DaiCounterKind, decode_counter_key},
    view::receipt_kinds,
};

/// The latest receipt of a kind's observations at a site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiKindReceipt {
    pub kind: DaiObservationKind,
    /// The latest time a send carrying observations of the kind finished
    /// for one of the site's current sensors, or `None` if there is none.
    ///
    /// Only the last such send of each sensor is kept, with the customer it
    /// was stored for, and it counts only if that is the customer asked for.
    pub time: Option<i64>,
    /// The sensor of that send.
    pub sensor: Option<String>,
}

/// The collection state of a site.
///
/// Its *current sensors* are those whose own site it is now and those with a
/// listed channel in it now, so one sensor can count for several sites. The
/// customer's storage sensors are none of them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSiteCollection {
    /// The site's active query state and counters.
    pub active_query: DaiSiteActiveQuery,
    /// The site token.
    pub site: String,
    /// The latest receipt of each of DHCP (O1), Kerberos (O4) and NTLM
    /// (O5), and then of each of ARP (O20), RADIUS (O27) and `DHCPv6` (O31)
    /// the customer has on, in kind number order. Of these only O5 decides no
    /// evidence gap.
    pub receipts: Vec<DaiKindReceipt>,
    /// The site's current sensors left out of its compared time by the
    /// 24-hour rule, in name order.
    pub quiet_sensors: Vec<String>,
    /// The (sensor, kind) pairs of the evidence gap kinds of the site's
    /// current sensors left out because their first send has not finished,
    /// ordered by sensor and kind number. A kind the customer has off is
    /// not listed, nor is NTLM (O5), which decides no evidence gap.
    pub unsent_pairs: Vec<(String, DaiObservationKind)>,
}

/// The cursor of a (sensor, kind) and how far it lags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCursorLag {
    pub kind: DaiObservationKind,
    pub cursor: i64,
    /// `now` minus the cursor.
    pub lag: i64,
}

/// The collection state of a sensor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSensorCollection {
    pub sensor: String,
    /// The current site of the sensor itself, whatever sites its channels are
    /// in; `None` if the customer has no default site.
    pub site: Option<String>,
    pub last_record_time: Option<i64>,
    /// The cursor of each kind the customer has on with a cursor row, in
    /// kind number order, also of the kinds that decide no evidence gap, such
    /// as NTLM (O5).
    pub cursors: Vec<DaiCursorLag>,
}

/// A range a (sensor, kind) skipped by the catch-up limit, or had not delivered
/// when the customer lost the sensor, `[start, end)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiCatchupGap {
    pub sensor: String,
    pub kind: DaiObservationKind,
    pub start: i64,
    pub end: i64,
}

/// A count of a date, days since the UNIX epoch in UTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiDailyCount {
    pub date: i32,
    pub count: u64,
}

/// A count of a date and a responding server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiServerDailyCount {
    /// The date, days since the UNIX epoch in UTC.
    pub date: i32,
    /// The responding server: the `server_ip` of an O4, O5 or O27.
    pub server_ip: IpAddr,
    pub count: u64,
}

/// The collection status of a customer.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiCollectionStatus {
    /// Each stored site, in token order.
    pub sites: Vec<DaiSiteCollection>,
    /// Each sensor of the customer, in name order. One that no node gives any
    /// more is among them while a site lists it or a channel of it, and then
    /// until the removal of the last channel takes effect. One that belongs to
    /// another customer now is not, whatever the sites list. The customer's
    /// storage sensors are left out.
    pub sensors: Vec<DaiSensorCollection>,
    /// The catch-up gaps of the customer still stored, those of `sensors` and
    /// those of sensors the customer lost, up to the time it lost them, ordered
    /// by sensor, kind number and start.
    pub catchup_gaps: Vec<DaiCatchupGap>,
    /// The slots started within the last 30 days of which observations were left out
    /// because of a limit, of any kind. Those of one sensor and kind that follow each
    /// other without a break are one entry if they agree in whether
    /// [`left_out`](DaiCutSlots::left_out) is above 0. The entry with the newest end
    /// comes first, and those with the same end are ordered by sensor and kind number.
    /// There are at most [`DAI_CUT_SLOTS_MAX_ENTRIES`](crate::DAI_CUT_SLOTS_MAX_ENTRIES).
    ///
    /// They are those stored for the customer, also of a sensor that it lost or that
    /// none of its sites lists. Those of its storage sensors are left out.
    pub cut_slots: Vec<DaiCutSlots>,
    /// Whether there are more entries than `cut_slots` has.
    pub has_more_cut_slots: bool,
    /// The slots skipped by the catch-up limit, per date, in date order.
    pub skipped_by_catchup: Vec<DaiDailyCount>,
    /// The relay DHCP observations whose site could not be determined, per
    /// date.
    pub relay_site_unknown: Vec<DaiDailyCount>,
    /// The observations filtered at receipt, per date.
    pub filtered_at_receipt: Vec<DaiDailyCount>,
    /// The pending observations deleted before they were applied, per
    /// date.
    pub not_applied: Vec<DaiDailyCount>,
    /// The account creations refused by the per-server daily cap of new
    /// accounts, 200, or 10,000 while the server is a confirmed domain
    /// controller, per date and responding server, in date and then server
    /// IP order.
    pub account_cap_exceeded: Vec<DaiServerDailyCount>,
    /// The devices O20 (ARP) and O37 (neighbor discovery) did not create because
    /// the creation cap they share was reached, per date.
    pub arp_device_cap_exceeded: Vec<DaiDailyCount>,
    /// The number of candidate unregistered ranges, from the addresses sensors
    /// saw, router advertisements and endpoints.
    pub candidate_ranges: usize,
}

impl DaiCollectionStatus {
    /// Returns the per-date list of the counter whose kind number is
    /// `counter`, or `None` if the status lists no such counter.
    fn daily_counts(&mut self, counter: u8) -> Option<&mut Vec<DaiDailyCount>> {
        [
            (
                DaiCounterKind::SkippedByCatchup,
                &mut self.skipped_by_catchup,
            ),
            (
                DaiCounterKind::RelaySiteUnknown,
                &mut self.relay_site_unknown,
            ),
            (
                DaiCounterKind::FilteredAtReceipt,
                &mut self.filtered_at_receipt,
            ),
            (DaiCounterKind::NotApplied, &mut self.not_applied),
            (
                DaiCounterKind::ArpDeviceCapExceeded,
                &mut self.arp_device_cap_exceeded,
            ),
        ]
        .into_iter()
        .find(|(kind, _)| kind.number() == counter)
        .map(|(_, list)| list)
    }
}

impl Dai<'_> {
    /// Returns the customer's collection status at `now`, as
    /// [`Store::dai_collection_status`](crate::Store::dai_collection_status)
    /// describes.
    pub(crate) fn collection_status(&self, customer: u32, now: i64) -> Result<DaiCollectionStatus> {
        let snapshot = self.db.snapshot();
        let view = self.customer_view(&snapshot, customer)?;
        let collections = self.present_collections(&snapshot, &view)?;
        let receipt_kinds = receipt_kinds(&view.settings);

        let mut sites = Vec::with_capacity(view.sites.len());
        for site in &view.sites {
            let current: Vec<&str> = view.sensors_in(&site.token, now).collect();
            let mut receipts = Vec::with_capacity(receipt_kinds.len());
            for kind in receipt_kinds.iter().copied() {
                let mut latest: Option<(i64, &str)> = None;
                for sensor in &current {
                    if let Some(time) = self.kind_receipt_in(&snapshot, customer, sensor, kind)?
                        && latest.is_none_or(|(held, _)| time > held)
                    {
                        latest = Some((time, sensor));
                    }
                }
                receipts.push(DaiKindReceipt {
                    kind,
                    time: latest.map(|(time, _)| time),
                    sensor: latest.map(|(_, sensor)| sensor.to_string()),
                });
            }
            let unsent_pairs = current
                .iter()
                .filter_map(|sensor| {
                    collections
                        .get(*sensor)
                        .map(|collection| (sensor, &collection.unsent))
                })
                .flat_map(|(sensor, kinds)| kinds.iter().map(|kind| (sensor.to_string(), *kind)))
                .collect();
            sites.push(DaiSiteCollection {
                active_query: self.site_active_query_in(
                    &snapshot,
                    &view,
                    &collections,
                    &site.token,
                    now,
                )?,
                site: site.token.clone(),
                receipts,
                quiet_sensors: view.select(&collections, &site.token, now, now).quiet,
                unsent_pairs,
            });
        }

        let sensors = collections
            .iter()
            .filter(|(sensor, _)| view.is_known_at(sensor, now))
            .map(|(sensor, collection)| DaiSensorCollection {
                sensor: sensor.clone(),
                site: view.site_at(sensor, now).map(str::to_string),
                last_record_time: collection.last_record_time,
                cursors: collection
                    .cursors
                    .iter()
                    .map(|(kind, cursor)| DaiCursorLag {
                        kind: *kind,
                        cursor: *cursor,
                        lag: now.saturating_sub(*cursor),
                    })
                    .collect(),
            })
            .collect();

        let catchup_gaps = self
            .customer_gaps(&snapshot, &view)?
            .into_iter()
            .filter(|gap| gap.is_past || view.is_known_at(&gap.sensor, now))
            .map(|gap| DaiCatchupGap {
                sensor: gap.sensor,
                kind: gap.kind,
                start: gap.start,
                end: gap.end,
            })
            .collect();

        let (cut_slots, has_more_cut_slots) = self.recent_cut_slots(&snapshot, &view, now)?;

        let mut status = DaiCollectionStatus {
            sites,
            sensors,
            catchup_gaps,
            cut_slots,
            has_more_cut_slots,
            ..DaiCollectionStatus::default()
        };
        self.add_counters(&snapshot, customer, &mut status)?;
        status.candidate_ranges = self.range_candidates_in(&snapshot, customer, now)?.len();
        Ok(status)
    }

    /// Adds the customer's daily counters as `snapshot` holds them to
    /// `status`.
    fn add_counters(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        status: &mut DaiCollectionStatus,
    ) -> Result<()> {
        for (key, value) in Self::scan(&self.counters, snapshot, &customer_key(customer))? {
            let (_, counter, date, subject) = decode_counter_key(&key)?;
            let count: u64 = super::super::deserialize(&value)?;
            if counter == DaiCounterKind::AccountCapExceeded.number() {
                if let CounterSubject::Server(server_ip) = subject {
                    status.account_cap_exceeded.push(DaiServerDailyCount {
                        date,
                        server_ip,
                        count,
                    });
                }
                continue;
            }
            if let Some(list) = status.daily_counts(counter) {
                list.push(DaiDailyCount { date, count });
            }
        }
        status
            .account_cap_exceeded
            .sort_unstable_by_key(|count| (count.date, count.server_ip));
        Ok(())
    }
}
