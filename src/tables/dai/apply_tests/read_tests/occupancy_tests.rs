//! Tests of which device used which IP when: the division of the time of an
//! address, the inherited past, special addresses, sites, the answer, the
//! refusals and what is read.
//!
//! Times are given in hours from the start of the window [`W`], so hour -1 is in
//! the day before the window and hour 24 in the day after it. Most tests write
//! the bindings as they are stored; those of `derived_tests` have observations
//! make them. `model_tests` compares the read with a plain model of the rules.

use review_protocol::types::{
    DeviceOccupancies, DeviceOccupancyAnswer, DeviceOccupancyRequest, MAX_OCCUPANCY_HISTORY_NANOS,
    MAX_OCCUPANCY_IPS, Measure, Occupancy, OccupancyWindow, RawEventKind,
};

use super::*;
use crate::{
    CounterpartScope, DaiDeviceOccupancyError, GroupByUnit, Indexable,
    NewTimeSeriesGenerationPolicy, PolicySite, SlotSize, WindowSize,
};

mod derived_tests;
mod model_tests;

/// The start of the asked window.
const W: i64 = NOON + 100 * DAY;
/// Long enough after any binding here.
const LATER: i64 = W + 60 * DAY;
/// The days of history most tests ask for.
const HISTORY: i64 = 5;

const X: &str = "10.0.0.1";
const Y: &str = "10.0.0.2";
const Z: &str = "10.0.0.3";
const V: &str = "fd00::1";
const U: &str = "fd00::2";

/// Returns the time `hour` hours after the start of the window.
fn h(hour: i64) -> i64 {
    W + hour * HOUR
}

fn dev(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// A binding as it is stored, in hours, with an inactivity time that ends it
/// unless `end` does.
#[derive(Clone, Copy, Debug)]
struct Stored {
    device: u128,
    start: i64,
    last: i64,
    lease: Option<i64>,
    /// The hours after `last` at which it becomes inactive.
    inactive: i64,
    end: Option<i64>,
    estimated: bool,
    shared: bool,
}

/// Returns a binding of `device` from hour `start` with its last evidence at hour
/// `last`, no lease and no stored end, which becomes inactive a day later.
fn seen(device: u128, start: i64, last: i64) -> Stored {
    Stored {
        device,
        start,
        last,
        lease: None,
        inactive: 24,
        end: None,
        estimated: false,
        shared: false,
    }
}

impl Stored {
    /// Returns the binding with a lease until hour `end`, twice as long inactive as
    /// the lease after the last evidence.
    fn leased(self, end: i64) -> Self {
        Self {
            lease: Some(end),
            inactive: 2 * (end - self.last).max(1),
            ..self
        }
    }

    /// Returns the binding with an observed end at hour `end`.
    fn ended(self, end: i64) -> Self {
        Self {
            end: Some(end),
            inactive: self.inactive.max(end - self.last),
            ..self
        }
    }

    fn inactive_after(self, inactive: i64) -> Self {
        Self { inactive, ..self }
    }

    fn on_shared_adapter(self) -> Self {
        Self {
            shared: true,
            ..self
        }
    }

    fn row(self) -> BindingRow {
        BindingRow {
            end: self.end.map(h),
            device: dev(self.device),
            evidence_kind: kind_number(Kind::DhcpLease),
            evidence_identifier: mac_id(1),
            server_id: None,
            last_strong: h(self.last),
            inactivity: self.inactive * HOUR,
            end_estimated: self.estimated,
            exclusion_close: false,
            tentative: false,
            device_by_ndp: false,
            lease_end: self.lease.map(h),
            dhcpv6_client: None,
            endpoint: None,
            shared_mac: self.shared,
        }
    }
}

/// A store with a policy of [`CUSTOMER`], whose sensors have delivered everything
/// up to [`LATER`], where the reads are made.
struct World {
    f: Fixture,
    /// The default site, the policy's unless its history is changed.
    site: String,
    policy: u32,
    /// An empty row of a device.
    device_row: DeviceRow,
}

impl std::ops::Deref for World {
    type Target = Fixture;

    fn deref(&self) -> &Fixture {
        &self.f
    }
}

fn new_policy(name: &str, customer_id: u32, site: &str) -> NewTimeSeriesGenerationPolicy {
    NewTimeSeriesGenerationPolicy {
        name: name.to_string(),
        raw_event_kind: RawEventKind::Conn,
        measure: Measure::Count,
        group_by: None,
        group_by_unit: GroupByUnit::Ip,
        counterpart_scope: CounterpartScope::Any,
        slot_size: SlotSize::FifteenMinutes,
        window_size: WindowSize::TwelveHours,
        utc_offset: 0,
        src_ip: None,
        dst_ip: None,
        sensors: vec![if customer_id == CUSTOMER { A } else { D }.to_string()],
        time_series_type: None,
        customer_id,
        site: Some(site.to_string()),
    }
}

fn world() -> World {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let policy = f
        .store
        .time_series_generation_policy_map()
        .insert(new_policy("policy", CUSTOMER, &site))
        .unwrap();
    let imported = import(&f, CUSTOMER, import_row("template", &[200], &[]));
    let mut device_row = f.device(imported);
    device_row.identifiers = Vec::new();
    device_row.operator_asset_id = None;
    for sensor in [A, B] {
        collecting(&f, sensor, LATER);
    }
    World {
        f,
        site,
        policy,
        device_row,
    }
}

impl World {
    /// Deletes all bindings, devices and declarations, and gives the policy the
    /// default site only. A test has one store at a time.
    fn clear(&self) {
        let db = self.db();
        for family in [
            crate::tables::DAI_BINDINGS,
            crate::tables::DAI_DEVICE_BINDINGS,
            crate::tables::DAI_DEVICES,
            crate::tables::DAI_FIXED_IPS,
            crate::tables::DAI_SHARED_IPS,
            crate::tables::DAI_SHARED_IP_HISTORY,
        ] {
            let cf = db.cf_handle(family).unwrap();
            for (key, _) in self.rows(family) {
                db.delete_cf(cf, key).unwrap();
            }
        }
        self.move_policy(&[]);
    }

    fn put_device(&self, device: u128, fixed: &[(&str, &str)]) {
        let row = DeviceRow {
            fixed_ips: fixed
                .iter()
                .map(|(site, addr)| ((*site).to_string(), ip(addr)))
                .collect(),
            ..self.device_row.clone()
        };
        let key = device_key(CUSTOMER, dev(device));
        self.put(super::super::super::super::DAI_DEVICES, &key, &row);
        for (site, addr) in fixed {
            let fixed: FixedIpRow = dev(device);
            self.put(
                super::super::super::super::DAI_FIXED_IPS,
                &address_key(CUSTOMER, site, ip(addr)),
                &fixed,
            );
        }
    }

    fn bind_at(&self, site: &str, addr: &str, bindings: &[Stored]) {
        for stored in bindings {
            let (start, row) = (h(stored.start), stored.row());
            self.put(
                super::super::super::super::DAI_BINDINGS,
                &binding_key(CUSTOMER, site, ip(addr), start),
                &row,
            );
            self.put(
                super::super::super::super::DAI_DEVICE_BINDINGS,
                &device_binding_key(CUSTOMER, row.device, site, ip(addr), start),
                &(),
            );
        }
    }

    /// Writes bindings of `addr` at the default site.
    fn bind(&self, addr: &str, bindings: &[Stored]) {
        self.bind_at(&self.site, addr, bindings);
    }

    /// Declares `addr` shared at `site` in each of `times`, in hours, the last one
    /// until now if it has no end.
    fn share(&self, site: &str, addr: &str, times: &[(i64, Option<i64>)]) {
        let key = address_key(CUSTOMER, site, ip(addr));
        let stored: Vec<(i64, Option<i64>)> = times
            .iter()
            .map(|(from, to)| (h(*from), to.map(h)))
            .collect();
        self.put(
            super::super::super::super::DAI_SHARED_IP_HISTORY,
            &key,
            &stored,
        );
        if let Some((declared_at, None)) = stored.last() {
            self.put(
                super::super::super::super::DAI_SHARED_IPS,
                &key,
                // A `SharedIpRow`: its memo, declaration time and owner.
                &(String::new(), *declared_at, None::<Uuid>),
            );
        }
    }

    /// Creates a site with no sensor.
    fn create_site(&self, name: &str) -> String {
        self.dai()
            .create_site(CUSTOMER, name, &[], &[], &NOON)
            .unwrap()
    }

    /// Gives the policy the sites `sites`, each from an hour on, after the default
    /// site.
    fn move_policy(&self, sites: &[(i64, &str)]) {
        let policies = self.store.time_series_generation_policy_map();
        let mut policy = policies.get_by_id(self.policy).unwrap().unwrap();
        policy.site_history = std::iter::once((i64::MIN, self.site.as_str()))
            .chain(sites.iter().map(|(hour, site)| (h(*hour), *site)))
            .map(|(effective_time, site)| PolicySite {
                effective_time,
                site: site.to_string(),
            })
            .collect();
        policy
            .site
            .clone_from(&policy.site_history.last().unwrap().site);
        let db = self.db();
        let cf = db
            .cf_handle(super::super::super::super::TIME_SERIES_GENERATION_POLICY)
            .unwrap();
        db.put_cf(cf, policy.indexed_key(), policy.value()).unwrap();
    }

    fn request(&self, ips: &[&str]) -> DeviceOccupancyRequest {
        DeviceOccupancyRequest {
            policy: self.policy,
            ips: ips.iter().map(|addr| ip(addr)).collect(),
            window: OccupancyWindow {
                start: W,
                end: W + DAY,
            },
            history_from: W - HISTORY * DAY,
        }
    }

    fn answer(&self, request: &DeviceOccupancyRequest) -> DeviceOccupancyAnswer {
        self.store
            .dai_device_occupancies(CUSTOMER, request, LATER)
            .unwrap()
    }

    /// Asks for `ips` with [`HISTORY`] days of history.
    fn ask(&self, ips: &[&str]) -> DeviceOccupancyAnswer {
        self.answer(&self.request(ips))
    }

    fn refused(&self, request: &DeviceOccupancyRequest) -> DaiDeviceOccupancyError {
        self.store
            .dai_device_occupancies(CUSTOMER, request, LATER)
            .unwrap_err()
            .downcast()
            .expect("a refusal")
    }
}

/// Returns the entry of `device`, if there is one.
fn entry(answer: &DeviceOccupancyAnswer, device: u128) -> Option<&DeviceOccupancies> {
    answer.devices.iter().find(|of| of.device == dev(device))
}

/// Returns hours from the start of the window, of a time on a whole hour.
fn hours(time: i64) -> i64 {
    assert_eq!((time - W) % HOUR, 0);
    (time - W) / HOUR
}

/// Returns when `device` used `addr` by its entry, in hours, whatever else changed
/// within an occupancy.
fn used(answer: &DeviceOccupancyAnswer, device: u128, addr: &str) -> Vec<(i64, i64)> {
    let mut used: Vec<(i64, i64)> = Vec::new();
    for occupancy in of(answer, device, addr) {
        let (start, end) = (hours(occupancy.start), hours(occupancy.end));
        match used.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => used.push((start, end)),
        }
    }
    used
}

/// Returns the occupancies of `addr` in the entry of `device`.
fn of<'a>(answer: &'a DeviceOccupancyAnswer, device: u128, addr: &str) -> Vec<&'a Occupancy> {
    let addr = ip(addr);
    entry(answer, device)
        .into_iter()
        .flat_map(|of| &of.occupancies)
        .filter(|occupancy| occupancy.ip == addr)
        .collect()
}

/// Returns the hours at which the days start in which `device` shares `addr` with
/// another device.
fn mixed(answer: &DeviceOccupancyAnswer, device: u128, addr: &str) -> Vec<i64> {
    let mut mixed: Vec<i64> = of(answer, device, addr)
        .into_iter()
        .flat_map(|occupancy| occupancy.mixed.iter().map(|day| hours(*day)))
        .collect();
    mixed.dedup();
    mixed
}

/// Returns when `device` used `addr` with whether the adapter was shared, in hours.
fn adapters(answer: &DeviceOccupancyAnswer, device: u128, addr: &str) -> Vec<(i64, i64, bool)> {
    let mut parts: Vec<(i64, i64, bool)> = Vec::new();
    for occupancy in of(answer, device, addr) {
        let (start, end) = (hours(occupancy.start), hours(occupancy.end));
        match parts.last_mut() {
            Some(last) if last.1 == start && last.2 == occupancy.shared_adapter => last.1 = end,
            _ => parts.push((start, end, occupancy.shared_adapter)),
        }
    }
    parts
}

/// The start of the asked range, in hours.
const FROM: i64 = -HISTORY * 24;

// ---- Dividing an IP ----

#[test]
fn an_ip_given_on_overnight_splits_at_the_day_boundary() {
    // A release at 18:00 and an ACK of another device at 9:00.
    let w = world();
    w.bind(X, &[seen(1, -30, -7).ended(-6), seen(2, 9, 9)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 2, X), [(0, 24)]);
    assert_none(&mixed(&answer, 2, X));
    // The earlier device has nothing in the window.
    assert_eq!(entry(&answer, 1), None);
    let mut earlier = w.request(&[X]);
    earlier.window = OccupancyWindow {
        start: h(-24),
        end: h(0),
    };
    let answer = w.answer(&earlier);
    assert_eq!(used(&answer, 1, X), [(FROM, 0)]);
    assert_none(&mixed(&answer, 1, X));
}

#[test]
fn a_lease_that_ran_out_early_on_the_day_of_the_next_device_gives_it_the_whole_day() {
    let w = world();
    for (last, lease, border) in [
        // Left without notice: the midpoint is before the day.
        (-12, 6, 0),
        (-12, 11, 0),
        // The midpoint is at the start of the day, or on it: renewed as used.
        (-6, 6, 6),
        (-3, 6, 6),
    ] {
        w.clear();
        w.bind(X, &[seen(1, -30, last).leased(lease), seen(2, 15, 15)]);
        w.bind(Y, &[seen(1, 8, 8)]);
        let answer = w.ask(&[X, Y]);
        assert_eq!(used(&answer, 2, X), [(border, 24)], "{last} {lease}");
        assert_eq!(used(&answer, 1, X), [(FROM, border)], "{last} {lease}");
        let shared: &[i64] = if border == 0 { &[] } else { &[0] };
        assert_eq!(mixed(&answer, 1, X), shared, "{last} {lease}");
        assert_eq!(mixed(&answer, 2, X), shared, "{last} {lease}");
    }
}

#[test]
fn the_exception_needs_the_lease_end_and_the_next_binding_on_one_day() {
    // The next binding is a day after the lease end: the rest of that day stays.
    let w = world();
    w.bind(X, &[seen(1, -60, -36).leased(-18), seen(2, 9, 9)]);
    w.bind(Y, &[seen(1, 1, 1)]);
    let answer = w.ask(&[X, Y]);
    assert_eq!(used(&answer, 1, X), [(FROM, 0)]);
    assert_eq!(used(&answer, 2, X), [(0, 24)]);

    // The next binding ended the certain time, before the lease did.
    w.clear();
    w.bind(X, &[seen(1, -60, -20).leased(12).ended(9), seen(2, 9, 9)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 9)]);
    assert_eq!(used(&answer, 2, X), [(9, 24)]);
}

#[test]
fn a_device_known_only_by_arp_keeps_the_rest_of_its_last_day() {
    let w = world();
    w.bind(X, &[seen(1, -60, -6), seen(2, 9, 9)]);
    let mut request = w.request(&[X]);
    request.window.start = W - DAY;
    let answer = w.answer(&request);
    assert_eq!(used(&answer, 1, X), [(FROM, 0)]);
    assert_eq!(used(&answer, 2, X), [(0, 24)]);
    assert_none(&mixed(&answer, 2, X));
}

#[test]
fn a_lease_renewed_in_the_evening_keeps_the_morning() {
    // Renewed at 21:00 for a day, used until the next morning.
    let w = world();
    w.bind(X, &[seen(1, -60, -3).leased(21).ended(10), seen(2, 10, 10)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 10)]);
    assert_eq!(used(&answer, 2, X), [(10, 24)]);
    assert_eq!(mixed(&answer, 1, X), [0]);
    assert_eq!(mixed(&answer, 2, X), [0]);
}

#[test]
fn an_observed_end_counts_only_without_a_binding_that_starts_then() {
    // A RADIUS session without updates that stopped at 17:00.
    let w = world();
    w.bind(X, &[seen(1, 9, 9).ended(17), seen(2, 18, 18)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 17)]);
    assert_eq!(used(&answer, 2, X), [(17, 24)]);
    // Closed by the next binding: only the evidence counts.
    w.clear();
    w.bind(X, &[seen(1, 9, 9).ended(17), seen(2, 17, 17)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 9)]);
    assert_eq!(used(&answer, 2, X), [(9, 24)]);
    // An estimated end is none.
    w.clear();
    let estimated = Stored {
        end: Some(17),
        estimated: true,
        ..seen(1, 9, 10).inactive_after(7)
    };
    w.bind(X, &[estimated, seen(2, 18, 18)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 10)]);
    assert_eq!(used(&answer, 2, X), [(10, 24)]);
    // Nor is one after the binding was inactive.
    w.clear();
    let late = Stored {
        end: Some(17),
        ..seen(1, 9, 10).inactive_after(2)
    };
    w.bind(X, &[late, seen(2, 18, 18)]);
    assert_eq!(used(&w.ask(&[X]), 1, X), [(FROM, 10)]);
}

#[test]
fn a_change_at_noon_is_mixed_with_and_without_a_gap() {
    let w = world();
    for start in [12, 14] {
        w.clear();
        w.bind(X, &[seen(1, -60, 11).ended(12), seen(2, start, 15)]);
        let answer = w.ask(&[X]);
        // Closed by the next binding, the evidence at 11:00 is what is certain.
        let border = if start == 12 { 11 } else { 12 };
        assert_eq!(used(&answer, 1, X), [(FROM, border)]);
        assert_eq!(used(&answer, 2, X), [(border, 24)]);
        assert_eq!(mixed(&answer, 1, X), [0]);
        assert_eq!(mixed(&answer, 2, X), [0]);
    }
}

#[test]
fn an_ip_unused_for_weeks_is_that_of_the_new_device_after_the_last_day() {
    let w = world();
    w.bind(X, &[seen(1, -600, -110), seen(2, 9, 9)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 2, X), [(-96, 24)]);
    assert_eq!(entry(&answer, 1), None);
}

#[test]
fn time_between_two_bindings_of_one_device_is_its_own() {
    let w = world();
    w.bind(X, &[seen(1, -100, -99), seen(1, 30, 31)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(of(&answer, 1, X).len(), 1);
}

#[test]
fn a_device_whose_evidence_stopped_keeps_the_day_of_the_effective_end() {
    let w = world();
    w.bind(X, &[seen(1, -90, -20)]);
    w.bind(Y, &[seen(1, -90, -50)]);
    let answer = w.ask(&[X, Y]);
    // The effective ends are at hour 4 and -26.
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, Y), [(FROM, -24)]);
    assert_eq!(w.ask(&[Y]).devices, []);
}

#[test]
fn an_end_on_a_day_boundary_belongs_to_the_day_before() {
    // The last evidence at the boundary: nothing of the next day.
    let w = world();
    w.bind(X, &[seen(1, -60, 0), seen(2, 30, 30)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 2, X), [(0, 24)]);
    assert_eq!(entry(&answer, 1), None);
    // The effective end there too.
    w.clear();
    w.bind(X, &[seen(1, -60, -24)]);
    assert_eq!(w.ask(&[X]).devices, []);
    // A binding whose only evidence is at its start, on the boundary: the end
    // is never on a day before the start.
    w.clear();
    w.bind(X, &[seen(1, 0, 0), seen(2, 30, 30)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(entry(&answer, 2), None);
}

#[test]
fn a_binding_with_evidence_only_at_its_start() {
    let w = world();
    w.bind(X, &[seen(1, 5, 5), seen(2, 7, 7), seen(3, 50, 50)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 5)]);
    assert_eq!(used(&answer, 2, X), [(5, 24)]);
    assert_eq!(entry(&answer, 3), None);
}

#[test]
fn bindings_after_the_window_count() {
    // The first binding of all.
    let w = world();
    w.bind(X, &[seen(1, 400, 401)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(of(&answer, 1, X).len(), 1);
    // The next one.
    w.clear();
    w.bind(X, &[seen(1, -70, -30), seen(2, 400, 401)]);
    assert_eq!(used(&w.ask(&[X]), 2, X), [(-24, 24)]);
}

#[test]
fn a_last_binding_with_an_observed_end_is_used_until_then() {
    // The last evidence is days before the end, and the device got a second IP
    // in between.
    let w = world();
    w.bind(X, &[seen(1, -110, -100).ended(5)]);
    w.bind(Y, &[seen(1, -30, 20)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    // So the first was not given up when the second one started.
    assert_eq!(used(&answer, 1, Y), [(FROM, 24)]);
}

// ---- The inherited past ----

#[test]
fn a_laptop_with_a_new_ip_every_day_inherits_one_past() {
    let w = world();
    // Device identification saw it first at hour -63, on X.
    w.bind(X, &[seen(1, -63, -56).ended(-55)]);
    w.bind(Y, &[seen(1, -39, -32).ended(-31)]);
    w.bind(Z, &[seen(1, 9, 16).ended(17)]);
    let answer = w.ask(&[Z]);
    assert_eq!(used(&answer, 1, X), [(FROM, -48)]);
    // The day a binding starts on is never taken out.
    assert_eq!(used(&answer, 1, Y), [(-48, -24)]);
    assert_eq!(used(&answer, 1, Z), [(-24, 24)]);
}

#[test]
fn an_ip_got_on_the_same_day_or_still_used_is_not_given_up() {
    // Two addresses at once: both are inherited, also if the binding of one
    // changed from ARP to a lease.
    let w = world();
    w.bind(X, &[seen(1, -90, 20)]);
    w.bind(
        Y,
        &[seen(1, -60, -40).ended(-40), seen(1, -40, 20).leased(30)],
    );
    let answer = w.ask(&[X, Y]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, Y), [(FROM, 24)]);

    // Both started on one day, and the first has ended when the second starts.
    w.clear();
    w.bind(X, &[seen(1, 1, 2).ended(2)]);
    w.bind(Y, &[seen(1, 5, 6)]);
    let answer = w.ask(&[Y]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, Y), [(FROM, 24)]);

    // The certain time ends just when the other starts: not before it.
    w.clear();
    w.bind(X, &[seen(1, -30, -10)]);
    w.bind(Y, &[seen(1, -10, 6)]);
    assert_eq!(used(&w.ask(&[Y]), 1, Y), [(FROM, 24)]);
}

#[test]
fn the_last_binding_of_the_other_ip_decides_whether_it_was_given_up() {
    let w = world();
    // The first one of X was over, the second one was not.
    w.bind(X, &[seen(1, -100, -99), seen(1, -40, -20)]);
    w.bind(Y, &[seen(1, -30, 20)]);
    assert_eq!(used(&w.ask(&[Y]), 1, Y), [(FROM, 24)]);
    // The second one of X started after that of Y.
    w.clear();
    w.bind(X, &[seen(1, -100, -99), seen(1, 3, 4)]);
    w.bind(Y, &[seen(1, -30, 20)]);
    let answer = w.ask(&[Y]);
    // The time between the bindings of X was the device's.
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, Y), [(-48, 24)]);
}

#[test]
fn only_an_ip_of_the_same_family_is_taken_out() {
    let w = world();
    w.bind(X, &[seen(1, -100, -99)]);
    w.bind(V, &[seen(1, -30, 20)]);
    let answer = w.ask(&[V]);
    assert_eq!(used(&answer, 1, V), [(FROM, 24)]);
    w.bind(U, &[seen(1, -90, -80)]);
    // The other IPv6 address had the time up to the end of its effective end.
    let answer = w.ask(&[V]);
    assert_eq!(used(&answer, 1, U), [(FROM, -48)]);
    assert_eq!(used(&answer, 1, V), [(-48, 24)]);
}

#[test]
fn a_temporary_address_keeps_the_day_of_its_binding() {
    let w = world();
    w.bind(U, &[seen(1, -90, -2).ended(-1)]);
    w.bind(V, &[seen(1, 14, 15)]);
    let answer = w.ask(&[V]);
    assert_eq!(used(&answer, 1, U), [(FROM, 0)]);
    assert_eq!(used(&answer, 1, V), [(0, 24)]);
}

#[test]
fn a_device_without_an_asked_ip_left_by_rule_8_has_no_entry() {
    let w = world();
    // Y is inherited through the window from a binding after it, when X had
    // been given up long before.
    w.bind(X, &[seen(1, -30, 20).ended(21)]);
    w.bind(Y, &[seen(1, 60, 70)]);
    assert_eq!(w.ask(&[Y]).devices, []);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, Y), []);
}

#[test]
fn what_another_ip_was_given_after_the_window_decides_rule_8() {
    let w = world();
    // Y starts long after the window, and what came of X by then decides.
    for (after, is_inherited) in [
        // Nothing: X was given up.
        (vec![], false),
        // Another binding of X, held when Y started.
        (vec![seen(1, 80, 110)], true),
        // Another one that ended before.
        (vec![seen(1, 80, 90)], false),
        // Another device had X in between, then this one again.
        (vec![seen(2, 50, 51), seen(1, 80, 110)], true),
        (vec![seen(1, 80, 81), seen(2, 83, 200)], false),
    ] {
        w.clear();
        w.bind(X, &[seen(1, -30, 20).ended(21)]);
        w.bind(X, &after);
        w.bind(Y, &[seen(1, 100, 101)]);
        let used = used(&w.ask(&[X]), 1, Y);
        let expected: &[(i64, i64)] = if is_inherited { &[(FROM, 24)] } else { &[] };
        assert_eq!(used, expected, "{after:?}");
    }
}

#[test]
fn an_ip_that_stays_fixed_to_the_device_is_not_given_up() {
    let w = world();
    let site = w.site.clone();
    // Of X, there is no binding, one that was over long before Y started, or one of
    // another device at that time.
    for of_x in [
        vec![],
        vec![seen(1, -100, -99).ended(-99)],
        vec![seen(2, -32, -28).ended(-28)],
    ] {
        w.clear();
        w.bind(X, &of_x);
        w.bind(Y, &[seen(1, -30, 20)]);
        w.put_device(1, &[(&site, X)]);
        w.put_device(2, &[]);
        let answer = w.ask(&[Y]);
        // While another device has X, only the time of that device is not its own.
        let is_lent = of_x.iter().any(|of| of.device == 2);
        let expected: &[(i64, i64)] = if is_lent {
            &[(FROM, -32), (-28, 24)]
        } else {
            &[(FROM, 24)]
        };
        assert_eq!(used(&answer, 1, X), expected, "{of_x:?}");
        if !is_lent {
            assert_eq!(used(&answer, 1, Y), [(FROM, 24)], "{of_x:?}");
        }
        // Without the declaration, X was given up if it had a binding of the device,
        // and Y inherits only what follows the day on which that ended.
        w.put_device(1, &[]);
        let key = address_key(CUSTOMER, &site, ip(X));
        let cf = w.db().cf_handle(crate::tables::DAI_FIXED_IPS).unwrap();
        w.db().delete_cf(cf, key).unwrap();
        let is_given_up = of_x.iter().any(|of| of.device == 1);
        let expected = if is_given_up { -96 } else { FROM };
        assert_eq!(used(&w.ask(&[Y]), 1, Y), [(expected, 24)], "{of_x:?}");
    }
}

// ---- What is read ----

/// Asserts that the read of `ips` reads the row of each device once at most, and
/// returns the devices whose rows it read, with its answer.
fn devices_read(w: &World, ips: &[&str]) -> (DeviceOccupancyAnswer, BTreeSet<u128>) {
    let cf = w.db().cf_handle(crate::tables::DAI_DEVICES).unwrap();
    let (answer, keys) = crate::tables::dai::snapshot_reads::of(cf, || w.ask(ips));
    let mut devices = BTreeSet::new();
    for key in keys {
        let device = Uuid::from_slice(key.get(key.len() - 16..).unwrap()).unwrap();
        assert_eq!(key, device_key(CUSTOMER, device));
        assert!(devices.insert(device.as_u128()), "{device} was read again");
    }
    (answer, devices)
}

#[test]
fn the_row_of_a_device_is_read_once() {
    let w = world();
    let (site, other) = (w.site.clone(), w.create_site("other"));
    w.put_device(1, &[(&site, Z)]);
    w.bind(X, &[seen(1, -30, 20)]);
    let (answer, devices) = devices_read(&w, &[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 24)]);
    // Found through the row alone.
    assert_eq!(used(&answer, 1, Z), [(FROM, 24)]);
    assert_eq!(devices, BTreeSet::from([1]));

    // Several addresses and periods, an id that was merged into the device, one of
    // a device without a row, and an address of the past.
    w.move_policy(&[(-60, &other), (-20, &site)]);
    let alias = AliasRow {
        current: dev(1),
        time: NOON,
        reason: AliasReason::Merged,
    };
    let key = alias_key(CUSTOMER, dev(7));
    w.put(crate::tables::DAI_DEVICE_ALIASES, &key, &alias);
    w.bind(X, &[seen(7, -300, -290), seen(7, -100, -90)]);
    w.bind(Y, &[seen(1, -10, 20), seen(8, 21, 22)]);
    w.bind_at(&other, X, &[seen(1, -50, -30)]);
    w.bind_at(&other, Y, &[seen(8, -50, -30)]);
    w.bind("10.0.0.4", &[seen(1, -400, -390), seen(8, -380, -370)]);
    let (answer, devices) = devices_read(&w, &[X, Y]);
    assert!(entry(&answer, 1).is_some() && entry(&answer, 8).is_some());
    assert_eq!(devices, BTreeSet::from([1, 7, 8]));

    // A device that rule 8 leaves without an asked address.
    w.clear();
    w.put_device(1, &[]);
    w.bind(X, &[seen(1, -30, 20).ended(21)]);
    w.bind(Y, &[seen(1, 60, 70)]);
    let (answer, devices) = devices_read(&w, &[Y]);
    assert_eq!(answer.devices, []);
    assert_eq!(devices, BTreeSet::from([1]));

    // The next call sees what was changed.
    w.put_device(1, &[(&w.site.clone(), Z)]);
    let (answer, _) = devices_read(&w, &[X]);
    assert_eq!(used(&answer, 1, Z), [(FROM, 24)]);
}

// ---- Special addresses ----

#[test]
fn a_fixed_ip_is_that_of_its_device_but_for_other_bindings() {
    let w = world();
    let site = w.site.clone();
    w.put_device(1, &[(&site, X), (&site, Y), (&site, V)]);
    w.put_device(2, &[]);
    w.bind(
        X,
        &[seen(2, -50, -40).inactive_after(5).on_shared_adapter()],
    );
    let mut request = w.request(&[X]);
    let answer = w.answer(&request);
    assert_eq!(used(&answer, 1, X), [(FROM, -50), (-35, 24)]);
    assert_eq!(mixed(&answer, 1, X), [-72, -48]);
    // Y and V never had a binding, and are found through the fixed addresses.
    assert_eq!(used(&answer, 1, Y), [(FROM, 24)]);
    assert_eq!(used(&answer, 1, V), [(FROM, 24)]);
    let entry_of_1 = entry(&answer, 1).unwrap();
    assert_eq!(entry_of_1.fixed_ipv6, [ip(V)]);
    assert_eq!(entry_of_1.ipv6_since, None);
    assert!(entry_of_1.occupancies.iter().all(|of| !of.shared_adapter));
    // The other device has just its binding.
    request.window.start = h(-72);
    let answer = w.answer(&request);
    assert_eq!(adapters(&answer, 2, X), [(-50, -35, true)]);
    assert_eq!(entry(&answer, 2).unwrap().occupancies.len(), 1);
}

#[test]
fn fixed_ipv6_addresses_are_those_of_the_site_at_the_end_of_the_window() {
    let w = world();
    let (site, other) = (w.site.clone(), w.create_site("other"));
    w.put_device(1, &[(&site, X)]);
    w.put_device(2, &[(&site, U), (&site, V), (&other, "fd00::9")]);
    w.put_device(3, &[(&other, "fd00::9")]);
    w.bind(U, &[seen(2, -300, -290)]);
    w.bind_at(&other, "fd00::8", &[seen(3, -900, -890)]);
    w.bind(Z, &[seen(3, 1, 2)]);
    let answer = w.ask(&[X, V, Z]);
    let of = |device| {
        let entry = entry(&answer, device).unwrap();
        (entry.ipv6_since, entry.fixed_ipv6.clone())
    };
    assert_eq!(of(1), (None, vec![]));
    assert_eq!(of(2), (Some(h(-300)), vec![ip(V), ip(U)]));
    // The earliest binding counts in any site and before the history.
    assert_eq!(of(3), (Some(h(-900)), vec![]));
    // What is used at another site is not listed.
    assert_eq!(used(&answer, 3, "fd00::8"), []);
    assert_eq!(used(&answer, 2, "fd00::9"), []);
}

#[test]
fn a_shared_ip_has_no_occupancy() {
    let w = world();
    let site = w.site.clone();
    w.put_device(1, &[(&site, Y)]);
    for addr in [X, Y] {
        w.bind(addr, &[seen(1, -80, 20)]);
        w.share(&site, addr, &[(30, None)]);
    }
    assert_eq!(w.ask(&[X, Y]).devices, []);

    // Shared for some time only, fixed and not.
    w.clear();
    let site = w.site.clone();
    w.put_device(1, &[(&site, Y)]);
    for addr in [X, Y] {
        w.bind(addr, &[seen(1, -80, 0), seen(1, 5, 20)]);
        w.share(&site, addr, &[(-100, Some(-90)), (1, Some(4))]);
    }
    let answer = w.ask(&[X, Y]);
    for addr in [X, Y] {
        assert_eq!(used(&answer, 1, addr), [(FROM, -100), (-90, 1), (4, 24)]);
    }
    // At a time before the declaration, the address is not shared yet.
    w.clear();
    let site = w.site.clone();
    w.bind(X, &[seen(1, -80, 20)]);
    w.share(&site, X, &[(30, None)]);
    let before = w
        .store
        .dai_device_occupancies(CUSTOMER, &w.request(&[X]), h(29))
        .unwrap();
    assert_eq!(used(&before, 1, X), [(FROM, 24)]);
}

#[test]
fn filled_time_has_the_adapter_of_the_binding_that_gave_it() {
    let w = world();
    // Rule 6: the later binding. Rule 5: the earlier one. Rule 7: the last.
    w.bind(
        X,
        &[
            seen(1, -90, -89).inactive_after(1).on_shared_adapter(),
            seen(1, -40, -39).inactive_after(1),
            seen(1, 10, 11).inactive_after(1).on_shared_adapter(),
        ],
    );
    let answer = w.ask(&[X]);
    assert_eq!(
        adapters(&answer, 1, X),
        [(FROM, -40, true), (-40, 10, false), (10, 24, true)]
    );
    // Rule 4: to the earlier device, and to the next one.
    for shared in [false, true] {
        w.clear();
        let (mut one, mut two) = (seen(1, -90, -30), seen(2, 10, 11));
        one.shared = shared;
        two.shared = !shared;
        w.bind(X, &[one, two]);
        w.bind(Y, &[seen(1, 1, 2)]);
        let answer = w.ask(&[X, Y]);
        assert_eq!(adapters(&answer, 1, X), [(FROM, -24, shared)]);
        assert_eq!(adapters(&answer, 2, X), [(-24, 24, !shared)]);
    }
}

// ---- Sites ----

#[test]
fn time_is_filled_across_a_change_of_the_site() {
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(-60, &other)]);
    w.bind(X, &[seen(1, -100, -80), seen(9, -20, 20)]);
    w.bind_at(&other, X, &[seen(9, -110, -100), seen(2, -30, 20)]);
    let answer = w.ask(&[X]);
    // The end of the day of the evidence, then the next device, also before the
    // change. Bindings of a site while the policy had another do not count.
    assert_eq!(used(&answer, 2, X), [(-72, 24)]);
    assert_eq!(answer.devices.len(), 1);
    // The same device on both sides.
    w.bind_at(&other, X, &[seen(1, -30, 20)]);
    assert_eq!(used(&w.ask(&[X]), 1, X), [(FROM, 24)]);
}

#[test]
fn a_use_in_another_site_is_left_out() {
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(-60, &other)]);
    w.bind(X, &[seen(1, -100, -99)]);
    w.bind(Y, &[seen(1, -50, 20)]);
    w.bind_at(&other, X, &[seen(1, -40, 20)]);
    w.bind_at(&other, Z, &[seen(1, -100, -80).inactive_after(5)]);
    let answer = w.ask(&[X]);
    let ips: BTreeSet<_> = entry(&answer, 1)
        .unwrap()
        .occupancies
        .iter()
        .map(|of| of.ip)
        .collect();
    assert_eq!(ips, BTreeSet::from([ip(X)]));
}

#[test]
fn an_ip_fixed_in_one_of_the_sites_gives_certain_time_to_the_other() {
    // Fixed before the change: rule 4 goes on from the change.
    let w = world();
    let (site, other) = (w.site.clone(), w.create_site("other"));
    w.move_policy(&[(-60, &other)]);
    w.put_device(1, &[(&site, X), (&other, Y)]);
    w.bind_at(&other, X, &[seen(2, 5, 20)]);
    let answer = w.ask(&[X, Y]);
    assert_eq!(used(&answer, 1, X), [(FROM, -48)]);
    assert_eq!(used(&answer, 2, X), [(-48, 24)]);
    // Fixed after the change: the piece from the change on has all before it.
    assert_eq!(used(&answer, 1, Y), [(FROM, 24)]);
    // Unless the site before had a binding.
    w.bind(Y, &[seen(3, -100, -90)]);
    let answer = w.ask(&[X, Y]);
    // X was the device's up to the change, so its certain time had not ended
    // before the piece of Y started.
    assert_eq!(used(&answer, 1, Y), [(-72, 24)]);
}

#[test]
fn an_end_made_by_the_change_is_neither_observed_nor_a_lease_end() {
    // The lease goes on beyond the change, and the binding of the other site
    // starts on the day of the change.
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(4, &other)]);
    w.bind(X, &[seen(1, -40, -30).leased(10)]);
    w.bind_at(&other, X, &[seen(2, 8, 9)]);
    let answer = w.ask(&[X]);
    // Were the lease end one, the whole day would be the next device's.
    assert_eq!(used(&answer, 1, X), [(FROM, 4)]);
    assert_eq!(used(&answer, 2, X), [(4, 24)]);
    // An observed end after the change is none: the evidence counts.
    w.clear();
    w.move_policy(&[(4, &other)]);
    w.bind(X, &[seen(1, -40, 1).ended(20)]);
    w.bind_at(&other, X, &[seen(2, 8, 9)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, X), [(FROM, 1)]);
    assert_eq!(used(&answer, 2, X), [(1, 24)]);
}

#[test]
fn a_binding_in_effect_at_the_change_counts_from_the_change() {
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(-60, &other), (-30, &w.site)]);
    // Before the first change and after the second: one binding, cut twice.
    w.bind(X, &[seen(1, -110, 20)]);
    w.bind_at(&other, X, &[seen(2, -90, -40).inactive_after(5)]);
    let answer = w.ask(&[X]);
    // The other binding goes from the change to hour -35, certain to -40.
    assert_eq!(used(&answer, 1, X), [(FROM, -60), (-40, 24)]);
    assert_eq!(mixed(&answer, 1, X), [-72, -48]);
}

#[test]
fn rows_of_one_site_next_to_each_other_are_one_period() {
    let w = world();
    let site = w.site.clone();
    w.move_policy(&[(4, &site)]);
    w.bind(X, &[seen(1, -40, -30).leased(10), seen(2, 12, 13)]);
    // The lease end is one, as nothing was cut at hour 4.
    assert_eq!(used(&w.ask(&[X]), 2, X), [(0, 24)]);
}

#[test]
fn a_removed_site_is_used_like_any_other() {
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(-60, &other), (40, &w.site)]);
    w.put_device(1, &[(&other, V)]);
    w.bind_at(&other, X, &[seen(1, -50, 2).inactive_after(3)]);
    collecting(&w, A, LATER);
    let before = w.ask(&[X]);
    assert_eq!(used(&before, 1, X), [(FROM, 24)]);
    assert_eq!(entry(&before, 1).unwrap().fixed_ipv6, [ip(V)]);
    let bound: Vec<_> = of(&before, 1, X)
        .into_iter()
        .map(|of| (hours(of.start), hours(of.end), of.bound))
        .collect();
    assert_eq!(bound, [(FROM, 0, false), (0, 5, true), (5, 24, false)]);
    w.dai().remove_site(CUSTOMER, &other, &h(100)).unwrap();
    assert!(
        !w.dai()
            .sites(CUSTOMER)
            .unwrap()
            .iter()
            .any(|site| site.token == other)
    );
    assert_eq!(w.ask(&[X]), before);
}

// ---- The answer ----

#[test]
fn a_device_split_by_bound_and_its_other_ips() {
    let w = world();
    w.bind(
        X,
        &[seen(1, 5, 9).ended(10), seen(1, 15, 16).inactive_after(2)],
    );
    w.bind(Y, &[seen(1, -50, -49)]);
    let answer = w.ask(&[X]);
    assert!(answer.enabled && answer.settled);
    let occupancy = |addr, from, to, bound| Occupancy {
        ip: ip(addr),
        start: h(from),
        end: h(to),
        bound,
        mixed: Vec::new(),
        shared_adapter: false,
    };
    assert_eq!(
        answer.devices,
        [DeviceOccupancies {
            device: dev(1),
            ipv6_since: None,
            fixed_ipv6: Vec::new(),
            // Y was given up, and had the time up to the end of its last day.
            occupancies: vec![
                occupancy(X, -24, 5, false),
                occupancy(X, 5, 10, true),
                occupancy(X, 10, 15, false),
                occupancy(X, 15, 18, true),
                occupancy(X, 18, 24, false),
                occupancy(Y, FROM, -24, false),
            ],
            truncated: false,
        }]
    );
}

#[test]
fn exactly_as_many_occupancies_as_fit_are_not_truncated() {
    let w = world();
    let addr = |n: i64| format!("fd00:1::{n:x}");
    // Bound for the whole window, so each address has one occupancy in it.
    for n in 0..1_000 {
        w.bind(&addr(n), &[seen(1, -1, 24)]);
    }
    let mut request = w.request(&[&addr(0)]);
    request.history_from = W;
    let answer = w.answer(&request);
    let of_1 = entry(&answer, 1).unwrap();
    assert_eq!((of_1.occupancies.len(), of_1.truncated), (1_000, false));
    // One more, which ended earlier, is the one left out.
    w.bind(Y, &[seen(1, -1, 5).ended(6), seen(2, 7, 8)]);
    let answer = w.answer(&request);
    let of_1 = entry(&answer, 1).unwrap();
    assert_eq!((of_1.occupancies.len(), of_1.truncated), (1_000, true));
    assert_eq!(used(&answer, 1, Y), []);
    // Its time still makes the day mixed for the other device.
    let mut request = w.request(&[Y]);
    request.history_from = W;
    let answer = w.answer(&request);
    assert_eq!(used(&answer, 1, Y), []);
    assert_eq!(mixed(&answer, 2, Y), [0]);
    assert!(entry(&answer, 1).unwrap().truncated);
}

#[test]
fn a_day_is_mixed_with_a_device_that_has_no_entry() {
    let w = world();
    w.bind(X, &[seen(1, -90, -31).ended(-30), seen(2, -28, 20)]);
    let answer = w.ask(&[X]);
    assert_eq!(entry(&answer, 1), None);
    assert_eq!(mixed(&answer, 2, X), [-48]);
    // The whole day counts, also what is of it before the asked range.
    let mut request = w.request(&[X]);
    request.history_from = h(-26);
    assert_eq!(mixed(&w.answer(&request), 2, X), [-48]);
    request.history_from = h(-24);
    assert_none(&mixed(&w.answer(&request), 2, X));
}

#[test]
fn settled_is_whether_the_evidence_reached_the_end_of_the_window() {
    let w = world();
    let other = w.create_site("other");
    w.bind(X, &[seen(1, 1, 2)]);
    let last = h(24) - 1;
    // `now` is a time at which both sensors were heard of lately.
    let settled = |time: i64| {
        set_cursor(&w, A, Kind::DhcpLease, time, true);
        let answer = w.ask(&[X]);
        let resolved = w
            .store
            .dai_resolve(
                CUSTOMER,
                &[at(Some(&w.site), X, last)],
                crate::DaiResolveOptions {
                    with_explanation: true,
                    ..Default::default()
                },
                LATER,
            )
            .unwrap()
            .remove(0)
            .unwrap();
        let is_late = resolved
            .explanation
            .unwrap()
            .gap_causes
            .iter()
            .any(|cause| matches!(cause, DaiGapCause::AfterComparedTime { .. }));
        assert_eq!(answer.settled, !is_late);
        answer.settled
    };
    assert!(settled(last));
    assert!(!settled(last - 1));
    assert!(settled(LATER));
    // A skipped part does not matter.
    set_gap(&w, A, Kind::DhcpLease, h(3), h(30));
    assert!(settled(LATER));

    // Only one of two sites is late, whichever it is, if the policy had both in
    // the window.
    w.dai()
        .update_site(
            CUSTOMER,
            &other,
            &DaiSiteUpdate {
                sensors: Some(&[B.to_string()]),
                ..DaiSiteUpdate::default()
            },
            &NOON,
        )
        .unwrap();
    for (sensor, late_site_first) in [(A, true), (B, false)] {
        for (moved, in_window) in [(12, true), (0, false), (24, true), (-5, false)] {
            collecting(&w, A, LATER);
            collecting(&w, B, LATER);
            set_cursor(&w, sensor, Kind::Kerberos, h(2), true);
            w.move_policy(&[(moved, &other)]);
            let had_late_site = if late_site_first {
                in_window
            } else {
                moved < 24
            };
            assert_eq!(w.ask(&[X]).settled, !had_late_site, "{sensor} {moved}");
        }
    }
}

#[test]
fn a_customer_with_device_identification_off_has_no_devices() {
    let w = world();
    w.bind(X, &[seen(1, 1, 2)]);
    switch(&w, false);
    let answer = w.ask(&[X]);
    assert!(!answer.enabled);
    assert_eq!(answer.devices, []);
    // A refusal comes first.
    let mut request = w.request(&[X]);
    request.policy = 77;
    assert_eq!(
        w.refused(&request),
        DaiDeviceOccupancyError::PolicyNotFound { policy: 77 }
    );
}

#[test]
fn each_refusal_has_a_kind_and_the_limits_are_accepted() {
    let w = world();
    let policies = w.store.time_series_generation_policy_map();
    let site = w.store.ensure_default_site(OTHER).unwrap();
    let foreign = policies.insert(new_policy("other", OTHER, &site)).unwrap();
    let removed = policies
        .insert(new_policy("removed", CUSTOMER, &w.site))
        .unwrap();
    policies.remove_unused(removed).unwrap();
    let request = w.request(&[X]);
    for policy in [removed, 1_000] {
        let request = DeviceOccupancyRequest {
            policy,
            ..request.clone()
        };
        assert_eq!(
            w.refused(&request),
            DaiDeviceOccupancyError::PolicyNotFound { policy }
        );
    }
    assert_eq!(
        w.refused(&DeviceOccupancyRequest {
            policy: foreign,
            ..request.clone()
        }),
        DaiDeviceOccupancyError::PolicyOfOtherCustomer { policy: foreign }
    );

    let many = |count: usize| DeviceOccupancyRequest {
        ips: (0..u32::try_from(count).unwrap())
            .map(|n| IpAddr::V4((0x0a00_0000 + n).into()))
            .collect(),
        ..request.clone()
    };
    assert_eq!(w.answer(&many(MAX_OCCUPANCY_IPS)).devices, []);
    assert_eq!(
        w.refused(&many(MAX_OCCUPANCY_IPS + 1)),
        DaiDeviceOccupancyError::TooManyIps { count: 1_001 }
    );

    let since = |history_from: i64| DeviceOccupancyRequest {
        history_from,
        ..request.clone()
    };
    let earliest = W - MAX_OCCUPANCY_HISTORY_NANOS;
    w.answer(&since(earliest));
    w.answer(&since(W));
    assert_eq!(
        w.refused(&since(earliest - 1)),
        DaiDeviceOccupancyError::HistoryTooLong {
            history_from: earliest - 1,
            start: W,
        }
    );
    let invalid = |history_from: i64, end: i64| DaiDeviceOccupancyError::InvalidTimes {
        history_from,
        start: W,
        end,
    };
    assert_eq!(w.refused(&since(W + 1)), invalid(W + 1, W + DAY));
    for end in [W, W - 1] {
        let mut request = request.clone();
        request.window.end = end;
        assert_eq!(w.refused(&request), invalid(request.history_from, end));
    }
    let mut request = request;
    request.window.end = W + 1;
    w.answer(&request);
}

#[test]
fn times_at_the_ends_of_their_range_do_not_overflow() {
    let w = world();
    let other = w.create_site("other");
    w.put_device(1, &[(&other, Y)]);
    w.bind(X, &[seen(1, 1, 2)]);
    w.move_policy(&[(2, &other)]);
    for (history_from, start, end) in [
        (i64::MIN, i64::MIN, i64::MIN + 1),
        (i64::MIN, i64::MIN + 5, i64::MIN + DAY),
        (i64::MAX - DAY, i64::MAX - 1, i64::MAX),
    ] {
        let mut request = w.request(&[X, Y]);
        request.history_from = history_from;
        request.window = OccupancyWindow { start, end };
        for occupancy in w
            .answer(&request)
            .devices
            .iter()
            .flat_map(|of| &of.occupancies)
        {
            assert!(history_from <= occupancy.start && occupancy.end <= end);
        }
    }
    // The first binding has all time before it.
    let mut request = w.request(&[X]);
    request.history_from = i64::MIN;
    request.window = OccupancyWindow {
        start: i64::MIN,
        end: i64::MIN + DAY,
    };
    let answer = w.answer(&request);
    let of_1 = of(&answer, 1, X);
    assert_eq!(of_1.len(), 1);
    assert_eq!((of_1[0].start, of_1[0].end), (i64::MIN, i64::MIN + DAY));
}

// ---- What is read ----

#[test]
fn only_the_bindings_that_can_decide_are_read() {
    let w = world();
    let other = w.create_site("other");
    // Device 3, which is in the answer, had both addresses long before, and one
    // more at a site the policy never had.
    w.bind(
        X,
        &[seen(3, -200, -190), seen(2, -150, -20), seen(3, 40, 41)],
    );
    w.bind(
        Y,
        &[
            seen(3, -220, -210),
            seen(3, -200, -190),
            seen(2, -150, -145),
        ],
    );
    w.bind_at(&other, V, &[seen(3, -400, -390), seen(3, 1, 2)]);
    let expected = w.ask(&[X]);
    // Rows that cannot be decoded: before the last binding from before the range,
    // after the first one from after the window, of an address no device of the
    // answer has in the range, and at the other site.
    let db = w.db();
    let cf = db
        .cf_handle(super::super::super::super::DAI_BINDINGS)
        .unwrap();
    for (site, addr, hour) in [
        (&w.site, X, -300),
        (&w.site, X, -200),
        (&w.site, X, 60),
        (&w.site, Y, -220),
        (&w.site, Y, -200),
        (&w.site, Y, 5),
        (&w.site, Z, 5),
        (&other, V, -400),
        (&other, V, 1),
    ] {
        let key = binding_key(CUSTOMER, site, ip(addr), h(hour));
        db.put_cf(cf, key, [0xff]).unwrap();
    }
    assert_eq!(w.ask(&[X]), expected);
    assert_eq!(used(&expected, 3, X), [(0, 24)]);
    assert_eq!(used(&expected, 3, Y), []);
    assert_eq!(entry(&expected, 3).unwrap().ipv6_since, Some(h(-400)));
}

#[test]
fn an_address_is_found_by_its_last_binding_before_the_range() {
    let w = world();
    let other = w.create_site("other");
    w.move_policy(&[(-48, &other)]);
    w.bind(X, &[seen(1, 1, 5)]);
    // In effect at the start of the range, and ended on the day before it.
    w.bind(Y, &[seen(1, FROM - 100, FROM + 5).inactive_after(1)]);
    w.bind(Z, &[seen(1, FROM - 100, FROM - 5).inactive_after(5)]);
    // At the other site it counts from the time the policy came there.
    w.bind_at(&other, V, &[seen(1, FROM - 100, -30).inactive_after(1)]);
    w.bind_at(&other, X, &[seen(1, 1, 5)]);
    let answer = w.ask(&[X]);
    assert_eq!(used(&answer, 1, Y), [(FROM, FROM + 24)]);
    assert_eq!(used(&answer, 1, Z), []);
    assert_eq!(used(&answer, 1, V), [(FROM, -24)]);
}
