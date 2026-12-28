//! Tests of the coverage of device identification: the groups active IPs
//! count in, the daily counts, the alert with its changes in the feed, the
//! reads, and what removes the rows of both tables.

mod visibility_tests;

use review_protocol::types::DaiAcctStatus;

use super::{
    super::{
        coverage::{CoverageState, daily_key, decode_daily_key},
        observation::ActivityRow,
        radius::RadiusAccountRow,
    },
    arp_tests::arp,
    kind_tests::dhcpv6,
    ndp_tests::ndp,
    radius_tests::radius,
    *,
};
use crate::{
    DAI_COVERAGE_MAX_SUBNETS, DaiCoverage, DaiCoverageCounts, DaiCoverageDay, DaiFeedChange,
    DaiFeedOrder, DaiFeedRequest, DaiSiteCoverage, DaiSubnetCoverage,
};

const DAILY: &str = super::super::super::DAI_COVERAGE_DAILY;
const STATE: &str = super::super::super::DAI_COVERAGE_STATE;
const ACTIVITY: &str = super::super::super::DAI_IP_ACTIVITY;
const FIXED: &str = super::super::super::DAI_FIXED_IPS;
/// A time after the learning period of the fixture's customer.
const START: i64 = NOON + 10 * DAY;
/// The number of IPs [`Fixture::covered`] makes active, so that one IP is
/// one percent.
const TOTAL: u8 = 100;

/// Returns the time `hours` hours after [`START`].
fn h(hours: i64) -> i64 {
    START + hours * HOUR
}

fn low(site: &str, percent: u8, threshold: u8) -> DaiFeedChange {
    DaiFeedChange::CoverageLow {
        site: site.to_string(),
        percent,
        threshold,
    }
}

fn recovered(site: &str, percent: u8, threshold: u8) -> DaiFeedChange {
    DaiFeedChange::CoverageRecovered {
        site: site.to_string(),
        percent,
        threshold,
    }
}

/// Returns counts of `resolved` and `unresolved` IPs, as
/// [`Fixture::covered`] makes them.
fn counts(resolved: u64, unresolved: u64) -> DaiCoverageCounts {
    DaiCoverageCounts {
        fixed: resolved,
        unresolved,
        ..DaiCoverageCounts::default()
    }
}

impl Fixture {
    fn default_site(&self) -> String {
        self.store.ensure_default_site(CUSTOMER).unwrap()
    }

    fn new_site(&self, name: &str) -> String {
        self.store
            .create_dai_site(CUSTOMER, name, &[], &[])
            .unwrap()
    }

    /// Makes `addr` last seen at `time`.
    fn seen(&self, customer: u32, site: &str, addr: IpAddr, time: i64) {
        self.put(
            ACTIVITY,
            &address_key(customer, site, addr),
            &ActivityRow {
                first_seen: time,
                last_seen: time,
            },
        );
    }

    /// Makes `total` addresses of `site` last seen at `time`, the first
    /// `resolved` of them fixed to a device, and no other one active.
    fn covered_of(&self, customer: u32, site: &str, resolved: u8, total: u8, time: i64) {
        for n in 0..=u8::MAX {
            let addr = IpAddr::from([10, 9, 0, n]);
            let key = address_key(customer, site, addr);
            for family in [ACTIVITY, FIXED] {
                let db = self.db();
                db.delete_cf(db.cf_handle(family).unwrap(), &key).unwrap();
            }
            if n < total {
                self.seen(customer, site, addr, time);
            }
            if n < resolved {
                self.put(FIXED, &key, &Uuid::nil());
            }
        }
    }

    /// Evaluates [`CUSTOMER`] at `time` with `percent` percent of
    /// [`TOTAL`] IPs of `site` resolved.
    fn evaluated(&self, site: &str, percent: u8, time: i64) {
        self.covered_of(CUSTOMER, site, percent, TOTAL, time);
        self.evaluate(time);
    }

    fn evaluate(&self, time: i64) {
        self.store.evaluate_dai_coverage(CUSTOMER, time).unwrap();
    }

    /// Writes [`CUSTOMER`]'s stored settings, changed by `change`, at `time`.
    fn save(&self, time: i64, change: impl FnOnce(&mut DaiSettingsUpdate)) -> DaiSettings {
        self.save_with(&time, change).unwrap()
    }

    fn save_with(
        &self,
        clock: &dyn Clock,
        change: impl FnOnce(&mut DaiSettingsUpdate),
    ) -> Result<DaiSettings> {
        let stored = self.store.dai_settings(CUSTOMER).unwrap();
        let mut update = DaiSettingsUpdate {
            device_account_identification: stored.device_account_identification,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: stored.inactivity_multiplier,
            no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
            evidence_aging_secs: stored.evidence_aging_secs,
            kerberos_preauth_realms: stored.kerberos_preauth_realms,
            coverage_alert_percent: None,
            history_retention_days: None,
            host_kinds: None,
        };
        change(&mut update);
        self.dai()
            .set_settings(CUSTOMER, stored.revision, &update, clock)
    }

    fn threshold(&self, percent: u8) {
        self.save(NOON, |update| update.coverage_alert_percent = Some(percent));
    }

    /// Returns the changes of [`CUSTOMER`]'s feed with the time each was
    /// recorded, which is also the one it was observed.
    fn feed(&self) -> Vec<(i64, DaiFeedChange)> {
        let request = DaiFeedRequest {
            order: DaiFeedOrder::OldestFirst,
            from: None,
            limit: 500,
            kinds: None,
            recorded: None,
        };
        self.store
            .dai_change_feed(CUSTOMER, &request, START)
            .unwrap()
            .changes
            .into_iter()
            .map(|entry| {
                assert_eq!(entry.recorded_at, entry.observed_at);
                (entry.recorded_at, entry.change)
            })
            .collect()
    }

    fn state(&self, site: &str) -> Option<CoverageState> {
        let dai = self.dai();
        dai.read(|txn| Dai::get_row(txn, &dai.coverage_state, &site_key(CUSTOMER, site)))
            .unwrap()
    }

    /// Returns the evaluations in a row below the threshold and since when
    /// the alert of `site` is open.
    fn alert(&self, site: &str) -> (u8, Option<i64>) {
        self.state(site)
            .map_or((0, None), |state| (state.low_evaluations, state.low_since))
    }

    /// Returns the daily rows of `customer`, by date and site.
    fn daily(&self, customer: u32) -> Vec<(i32, String, DaiCoverageCounts)> {
        self.rows_of(DAILY, customer)
            .into_iter()
            .map(|(key, value)| {
                let (date, site) = decode_daily_key(&key).unwrap();
                (
                    date,
                    site,
                    super::super::super::deserialize(&value).unwrap(),
                )
            })
            .collect()
    }

    fn put_daily(&self, site: &str, date: i32, counts: DaiCoverageCounts) {
        self.put(DAILY, &daily_key(CUSTOMER, date, site), &counts);
    }

    fn coverage(&self, now: i64) -> DaiCoverage {
        self.store.dai_coverage(CUSTOMER, now).unwrap()
    }

    /// Returns the coverage of `site` at `now`.
    fn site_coverage(&self, site: &str, now: i64) -> DaiSiteCoverage {
        self.coverage(now)
            .sites
            .into_iter()
            .find(|coverage| coverage.site == site)
            .expect("the customer has the site")
    }

    fn counts(&self, site: &str, now: i64) -> DaiCoverageCounts {
        self.site_coverage(site, now).counts
    }

    fn subnets(&self, site: &str, now: i64) -> Vec<DaiSubnetCoverage> {
        self.store
            .dai_coverage_subnets(CUSTOMER, site, now)
            .unwrap()
    }

    /// Declares `addrs` of `site` shared at `time`, and nothing else.
    fn share(&self, site: &str, addrs: &[&str], time: i64) {
        let entries: Vec<_> = addrs
            .iter()
            .map(|addr| DaiSharedIpEntry {
                site: site.to_string(),
                ip: ip(addr),
                memo: String::new(),
                owner_device: None,
            })
            .collect();
        let revision = self.store.dai_shared_ips(CUSTOMER).unwrap().revision;
        self.dai()
            .replace_shared_ips(CUSTOMER, revision, &entries, time)
            .unwrap();
    }
}

/// Returns the body of a RADIUS session `session` of a host with no MAC, as
/// a VPN concentrator reports it.
fn vpn(session: &str, time: i64, status: DaiAcctStatus, addr: &str) -> DaiObservationBody {
    let mut body = radius(time, status, Some(addr));
    if let DaiObservationBody::RadiusSession {
        session_id,
        calling_station_id,
        calling_mac,
        ..
    } = &mut body
    {
        *session_id = session.to_string();
        *calling_station_id = "198.51.100.7".to_string();
        *calling_mac = None;
    }
    body
}

// ---- The groups ----

#[test]
fn every_active_ip_counts_in_the_first_group_that_applies() {
    let f = setup();
    let site = f.default_site();
    let (dhcp, v6, by_arp, session, fixed, bound_and_fixed, pool, plain) = (
        "10.0.0.1", "fd00::2", "10.0.0.3", "10.0.0.9", "10.0.0.5", "10.0.0.6", "10.0.0.7",
        "10.0.0.8",
    );
    let (shared_bound, shared_pool) = ("10.0.0.10", "10.0.0.11");
    let (by_ndp, tentative) = ("fd00::3", "fd00::4");
    f.applied(A, &Lease::ack(t(10), dhcp, 1));
    f.applied(A, &Lease::ack(t(10), bound_and_fixed, 6));
    f.applied(A, &Lease::ack(t(10), shared_bound, 10));
    // The MAC of the Reply is one the DHCP server gave a device already.
    f.applied(A, &Lease::ack(t(10), "10.0.0.99", 9));
    f.observed(A, &dhcpv6(t(20), v6, None), t(20), t(20));
    f.observed(A, &arp(3, by_arp), t(10), t(10));
    f.observed(A, &ndp(3, by_ndp, DaiNeighborClaim::Claimed), t(10), t(10));
    f.observed(
        A,
        &ndp(4, tentative, DaiNeighborClaim::Tentative),
        t(10),
        t(10),
    );
    f.observed(
        A,
        &radius(t(10), DaiAcctStatus::Start, Some(session)),
        t(10),
        t(10),
    );
    for (name, addr) in [("pool", pool), ("shared", shared_pool)] {
        f.observed(
            A,
            &vpn(name, t(10), DaiAcctStatus::Start, addr),
            t(10),
            t(10),
        );
    }
    for addr in [fixed, bound_and_fixed, shared_bound] {
        f.put(FIXED, &address_key(CUSTOMER, &site, ip(addr)), &Uuid::nil());
    }
    // An 802.1X session opens an account binding next to its device binding.
    let accounts: Vec<IpAddr> = f
        .rows("dai account bindings")
        .iter()
        .map(|(key, _)| decode_binding_key(key).unwrap().2)
        .collect();
    assert_eq!(accounts, [ip(pool), ip(session), ip(shared_pool)]);
    let kinds: Vec<(IpAddr, Option<Kind>)> = f
        .binding_rows(CUSTOMER)
        .into_iter()
        .map(|(_, ip, _, row)| (ip, kind_from_number(row.evidence_kind)))
        .collect();
    assert!(kinds.contains(&(ip(session), Some(Kind::RadiusSession))));

    f.share(&site, &[shared_bound, shared_pool], t(70));
    let last_seen = t(60);
    let every = [
        dhcp,
        v6,
        by_arp,
        session,
        fixed,
        bound_and_fixed,
        pool,
        plain,
        shared_bound,
        shared_pool,
        by_ndp,
        tentative,
    ];
    for addr in every {
        f.seen(CUSTOMER, &site, ip(addr), last_seen);
    }
    let found = f.counts(&site, m(5));
    assert_eq!(
        found,
        DaiCoverageCounts {
            // One of the two is also fixed.
            dhcp: 2,
            dhcpv6: 1,
            arp: 1,
            radius: 1,
            fixed: 1,
            shared: 2,
            account_only: 1,
            unresolved: 1,
            endpoint_report: 0,
            ndp: 2,
            // All three of the /64 are bound.
            ipv6_not_visible: 0,
        }
    );
    assert_eq!((found.resolved(), found.base()), (8, 9));
    assert_eq!(found.percent(), Some(88));
    let grouped = found.base() + found.shared + found.account_only;
    assert_eq!(grouped, u64::try_from(every.len()).unwrap());

    // A declaration later than "now" is not one yet.
    let before = f.counts(&site, t(65));
    assert_eq!(before.shared, 0);
    // Withdrawn, the addresses count by their bindings again.
    f.share(&site, &[], t(80));
    let after = f.counts(&site, m(5));
    assert_eq!(after.shared, 0);
    assert_eq!(after.account_only, 2);
}

#[test]
fn only_a_binding_in_effect_at_the_last_seen_time_resolves() {
    let f = setup();
    let site = f.default_site();
    let addr = ip("10.0.0.1");
    f.applied(A, &Lease::ack(t(100), "10.0.0.1", 1));
    f.applied(A, &Lease::release(t(200), "10.0.0.1", 1));
    let pool = ip("10.0.0.7");
    f.observed(
        A,
        &vpn("pool", t(100), DaiAcctStatus::Start, "10.0.0.7"),
        t(100),
        t(100),
    );
    f.observed(
        A,
        &vpn("pool", t(200), DaiAcctStatus::Stop, "10.0.0.7"),
        t(200),
        t(200),
    );
    let ends: Vec<_> = f
        .rows("dai account bindings")
        .iter()
        .map(|(_, value)| {
            let row: RadiusAccountRow = super::super::super::deserialize(value).unwrap();
            row.end
        })
        .collect();
    assert_eq!(ends, [Some(t(200))]);

    for (last_seen, in_effect) in [
        (t(100) - 1, false),
        (t(100), true),
        (t(200) - 1, true),
        (t(200), false),
    ] {
        f.seen(CUSTOMER, &site, addr, last_seen);
        f.seen(CUSTOMER, &site, pool, last_seen);
        let expected = if in_effect {
            DaiCoverageCounts {
                dhcp: 1,
                account_only: 1,
                ..DaiCoverageCounts::default()
            }
        } else {
            counts(0, 2)
        };
        assert_eq!(f.counts(&site, m(10)), expected, "{last_seen}");
    }
    // An operator's fixed IP has no time.
    f.put(FIXED, &address_key(CUSTOMER, &site, addr), &Uuid::nil());
    assert_eq!(f.counts(&site, m(10)), counts(1, 1));
    // It comes before an account binding in effect.
    f.seen(CUSTOMER, &site, pool, t(150));
    assert_eq!(f.counts(&site, m(10)).account_only, 1);
    f.put(FIXED, &address_key(CUSTOMER, &site, pool), &Uuid::nil());
    assert_eq!(f.counts(&site, m(10)), counts(2, 0));
}

#[test]
fn an_ip_is_active_for_24_hours_after_it_was_last_seen() {
    let f = setup();
    let site = f.default_site();
    for (time, active) in [
        (START - DAY - 1, 0),
        (START - DAY, 1),
        (START, 1),
        (START + 1, 0),
    ] {
        f.seen(CUSTOMER, &site, ip("10.0.0.1"), time);
        assert_eq!(f.counts(&site, START), counts(0, active), "{time}");
        assert_eq!(f.subnets(&site, START).len(), usize::from(active == 1));
    }
}

#[test]
fn the_percent_is_rounded_down_and_missing_without_a_base() {
    let left_out = DaiCoverageCounts {
        shared: 3,
        account_only: 4,
        ..DaiCoverageCounts::default()
    };
    assert_eq!((left_out.base(), left_out.percent()), (0, None));
    for (resolved, unresolved, percent) in [
        (0, 1, 0),
        (1, 0, 100),
        (1, 2, 33),
        // Just below 50 and 100 percent.
        (499, 501, 49),
        (500, 500, 50),
        (999, 1, 99),
    ] {
        let counts = counts(resolved, unresolved);
        assert_eq!(counts.percent(), Some(percent));
        assert_eq!(counts.base(), resolved + unresolved);
    }
}

#[test]
fn each_site_counts_its_own_addresses() {
    let f = setup();
    let default = f.default_site();
    let (east, west) = (f.new_site("east"), f.new_site("west"));
    let addr = ip("10.0.0.1");
    for site in [&default, &east, &"removed0".to_string()] {
        f.seen(CUSTOMER, site, addr, START);
    }
    f.put(FIXED, &address_key(CUSTOMER, &east, addr), &Uuid::nil());
    f.evaluate(START);

    let date = date_of(START).unwrap();
    let mut expected = vec![
        (date, default, counts(0, 1)),
        (date, east, counts(1, 0)),
        // A site without active IPs has a row of zeros, and activity left
        // from a site the customer does not have makes no row.
        (date, west, DaiCoverageCounts::default()),
    ];
    expected.sort_unstable_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(f.daily(CUSTOMER), expected);
    let coverage = f.coverage(START);
    let sites: Vec<_> = coverage
        .sites
        .iter()
        .map(|site| (date, site.site.clone(), site.counts))
        .collect();
    assert_eq!(sites, expected);
    assert_eq!(f.subnets("removed0", START), []);
}

#[test]
fn a_customer_with_identification_off_is_not_evaluated() {
    let f = setup();
    let site = f.default_site();
    f.save(NOON, |update| update.device_account_identification = false);
    let guard = f.rows(super::super::super::DAI_SITE_POLICY_GUARD);
    f.evaluated(&site, 0, START);
    // Nor is one whose settings were never written.
    f.store.evaluate_dai_coverage(OTHER, START).unwrap();
    assert_eq!((f.count(DAILY), f.count(STATE)), (0, 0));
    assert_eq!(f.rows(super::super::super::DAI_SITE_POLICY_GUARD), guard);
    // The counts of the time of the read are still there.
    assert_eq!(f.counts(&site, START), counts(0, 100));
}

// ---- The days ----

#[test]
fn a_date_keeps_its_last_counts() {
    let f = setup();
    let site = f.default_site();
    let date = date_of(START).unwrap();
    let midnight = i64::from(date + 1) * DAY;
    f.evaluated(&site, 60, midnight - 2 * HOUR);
    f.evaluated(&site, 70, midnight - 1);
    assert_eq!(f.daily(CUSTOMER), [(date, site.clone(), counts(70, 30))]);
    f.evaluated(&site, 80, midnight);
    f.evaluated(&site, 90, midnight + HOUR);
    assert_eq!(
        f.daily(CUSTOMER),
        [
            (date, site.clone(), counts(70, 30)),
            (date + 1, site.clone(), counts(90, 10)),
        ]
    );
    let days = [
        DaiCoverageDay {
            date,
            counts: counts(70, 30),
        },
        DaiCoverageDay {
            date: date + 1,
            counts: counts(90, 10),
        },
    ];
    assert_eq!(f.site_coverage(&site, midnight + HOUR).days, days);
    // A read of an earlier time has no date after it.
    assert_eq!(f.site_coverage(&site, midnight - 1).days, days[..1]);
}

#[test]
fn reads_and_retention_keep_the_same_30_dates() {
    let f = setup();
    let site = f.default_site();
    let today = date_of(START).unwrap();
    // The date 5 days ago has no row.
    for ago in [31, 30, 29, 28, 0] {
        f.put_daily(&site, today - ago, counts(1, 1));
        f.put_daily("removed0", today - ago, counts(1, 1));
    }
    let read = |f: &Fixture| -> Vec<i32> {
        let days = f.site_coverage(&site, START).days;
        days.iter().map(|day| today - day.date).collect()
    };
    assert_eq!(read(&f), [29, 28, 0]);
    f.retention(START);
    let left: Vec<_> = f
        .daily(CUSTOMER)
        .into_iter()
        .map(|(date, site, _)| (today - date, site))
        .collect();
    let mut expected: Vec<_> = [29, 28, 0]
        .into_iter()
        .flat_map(|ago| [(ago, "removed0".to_string()), (ago, site.clone())])
        .collect();
    expected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    assert_eq!(left, expected);
    assert_eq!(read(&f), [29, 28, 0]);
}

// ---- The alert ----

#[test]
fn the_third_low_evaluation_in_a_row_opens_the_alert_once() {
    let f = setup();
    let site = f.default_site();
    // Two low ones and one that is not start over.
    for (hour, percent, in_a_row) in [(0, 49, 1), (1, 0, 2), (2, 50, 0), (3, 49, 1), (4, 48, 2)] {
        f.evaluated(&site, percent, h(hour));
        assert_eq!(f.alert(&site), (in_a_row, None), "{hour}");
    }
    assert_eq!(f.feed(), []);
    f.evaluated(&site, 47, h(5));
    assert_eq!(f.feed(), [(h(5), low(&site, 47, 50))]);
    assert_eq!(f.site_coverage(&site, h(5)).low_since, Some(h(5)));
    // Nothing more while it stays low.
    for hour in 6..12 {
        f.evaluated(&site, 10, h(hour));
    }
    assert_eq!(f.feed().len(), 1);
    assert_eq!(f.site_coverage(&site, h(11)).low_since, Some(h(5)));
}

#[test]
fn an_open_alert_closes_5_points_above_the_threshold_or_at_100() {
    for (threshold, low_percent, still_open, closes) in [
        (1, 0, 5, 6),
        (50, 49, 54, 55),
        (95, 94, 99, 100),
        (96, 95, 99, 100),
        (100, 99, 99, 100),
    ] {
        let f = setup();
        let site = f.default_site();
        f.threshold(threshold);
        // At the threshold nothing is low.
        for hour in 0..3 {
            f.evaluated(&site, threshold, h(hour));
        }
        assert_eq!(f.state(&site), None);
        for hour in 3..6 {
            f.evaluated(&site, low_percent, h(hour));
        }
        let opened = (h(5), low(&site, low_percent, threshold));
        assert_eq!(f.feed(), std::slice::from_ref(&opened), "{threshold}");
        f.evaluated(&site, still_open, h(6));
        assert_eq!(f.feed().len(), 1, "{threshold}");
        assert_eq!(f.alert(&site).1, Some(h(5)));
        f.evaluated(&site, closes, h(7));
        let closed = (h(7), recovered(&site, closes, threshold));
        assert_eq!(f.feed(), [opened, closed], "{threshold}");
        assert_eq!(f.state(&site), None);
        assert_eq!(f.site_coverage(&site, h(7)).low_since, None);
        // A recovery comes only of an open alert, and the next low one after
        // three evaluations.
        f.evaluated(&site, 100, h(8));
        for hour in 9..11 {
            f.evaluated(&site, low_percent, h(hour));
        }
        assert_eq!(f.feed().len(), 2, "{threshold}");
        f.evaluated(&site, low_percent, h(11));
        assert_eq!(
            f.feed().last(),
            Some(&(h(11), low(&site, low_percent, threshold)))
        );
    }
}

#[test]
fn a_threshold_of_0_evaluates_no_alert() {
    let f = setup();
    let site = f.default_site();
    f.threshold(0);
    for hour in 0..5 {
        f.evaluated(&site, 0, h(hour));
    }
    assert_eq!(f.feed(), []);
    assert_eq!(f.count(STATE), 0);
    // The rows of the days are still written, on both sides of midnight.
    let date = date_of(START).unwrap();
    assert_eq!(
        f.daily(CUSTOMER),
        [
            (date, site.clone(), counts(0, 100)),
            (date + 1, site, counts(0, 100)),
        ]
    );
    assert_eq!(f.coverage(h(5)).threshold, 0);
}

#[test]
fn an_evaluation_with_a_base_below_20_leaves_the_alert_as_it_is() {
    let f = setup();
    let site = f.default_site();
    let small = |resolved: u8, base: u8, time: i64| {
        f.covered_of(CUSTOMER, &site, resolved, base, time);
        f.evaluate(time);
        assert_eq!(
            f.daily(CUSTOMER).last().unwrap().2,
            counts(u64::from(resolved), u64::from(base - resolved))
        );
    };
    small(0, 20, h(0));
    small(0, 20, h(1));
    assert_eq!(f.alert(&site), (2, None));
    // Neither a low nor a high one of 19 IPs counts, nor one of none.
    small(0, 19, h(2));
    small(19, 19, h(3));
    small(0, 0, h(4));
    assert_eq!(f.alert(&site), (2, None));
    small(0, 20, h(5));
    assert_eq!(f.feed(), [(h(5), low(&site, 0, 50))]);
    // It does not recover on 19 either.
    small(19, 19, h(6));
    assert_eq!(f.alert(&site).1, Some(h(5)));
    small(20, 20, h(7));
    assert_eq!(f.feed().last(), Some(&(h(7), recovered(&site, 100, 50))));
}

#[test]
fn shared_and_account_only_ips_do_not_count_toward_the_base_of_the_alert() {
    let f = setup();
    let site = f.default_site();
    f.covered_of(CUSTOMER, &site, 0, 19, START);
    f.share(&site, &["10.0.0.1", "10.0.0.2"], NOON);
    for addr in ["10.0.0.1", "10.0.0.2"] {
        f.seen(CUSTOMER, &site, ip(addr), START);
    }
    for hour in 0..4 {
        f.evaluate(h(hour));
    }
    assert_eq!(f.counts(&site, h(3)).shared, 2);
    assert_eq!((f.count(STATE), f.feed()), (0, Vec::new()));
}

#[test]
fn the_alerts_of_two_sites_do_not_affect_each_other() {
    let f = setup();
    let (one, two) = (f.default_site(), f.new_site("east"));
    for hour in 0..4 {
        f.covered_of(CUSTOMER, &one, 10, TOTAL, h(hour));
        // Low from the second evaluation on.
        let percent = if hour == 0 { 90 } else { 20 };
        f.covered_of(CUSTOMER, &two, percent, TOTAL, h(hour));
        f.evaluate(h(hour));
    }
    assert_eq!(
        f.feed(),
        [(h(2), low(&one, 10, 50)), (h(3), low(&two, 20, 50))]
    );
    f.covered_of(CUSTOMER, &one, 80, TOTAL, h(4));
    f.evaluate(h(4));
    assert_eq!(f.feed().last(), Some(&(h(4), recovered(&one, 80, 50))));
    assert_eq!(f.alert(&two).1, Some(h(3)));

    // Several of one evaluation are all written.
    f.covered_of(CUSTOMER, &two, 80, TOTAL, h(5));
    f.evaluate(h(5));
    for hour in 6..9 {
        for site in [&one, &two] {
            f.covered_of(CUSTOMER, site, 30, TOTAL, h(hour));
        }
        f.evaluate(h(hour));
    }
    let mut both = [one, two];
    both.sort_unstable();
    let feed = f.feed();
    assert_eq!(
        feed[feed.len() - 2..],
        both.map(|site| (h(8), low(&site, 30, 50)))
    );
}

#[test]
fn a_site_low_from_the_start_is_reported_after_the_7_days() {
    let f = setup();
    let site = f.default_site();
    f.save(START, |update| update.device_account_identification = false);
    f.save(START, |update| update.device_account_identification = true);
    let end = START + 7 * DAY;
    for time in [START, h(1), h(2), h(3), end - HOUR, end - 1] {
        f.evaluated(&site, 0, time);
    }
    assert_eq!((f.count(STATE), f.feed()), (0, Vec::new()));
    f.evaluated(&site, 0, end);
    f.evaluated(&site, 0, end + HOUR);
    assert_eq!((f.alert(&site), f.feed()), ((2, None), Vec::new()));
    f.evaluated(&site, 0, end + 2 * HOUR);
    assert_eq!(f.feed(), [(end + 2 * HOUR, low(&site, 0, 50))]);
}

// ---- What resets the alert ----

#[test]
fn the_threshold_setting_defaults_to_50_and_is_at_most_100() {
    let f = setup();
    assert_eq!(DaiSettings::default().coverage_alert_percent, 50);
    assert_eq!(f.coverage(START).threshold, 50);
    for percent in [100, 0, 1] {
        let stored = f.save(NOON, |update| update.coverage_alert_percent = Some(percent));
        assert_eq!(stored.coverage_alert_percent, percent);
        assert_eq!(f.coverage(START).threshold, percent);
        // A save without it keeps it.
        let stored = f.save(NOON, |update| update.inactivity_multiplier += 1);
        assert_eq!(stored.coverage_alert_percent, percent);
    }
    let before = f.store.dai_settings(CUSTOMER).unwrap();
    let error = f
        .save_with(&NOON, |update| update.coverage_alert_percent = Some(101))
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<DaiConfigError>(),
        Some(&DaiConfigError::InvalidSettings {
            field: "coverage_alert_percent"
        })
    );
    assert_eq!(f.store.dai_settings(CUSTOMER).unwrap(), before);
}

/// Returns a fixture with a second site, whose default site has an open
/// alert and whose second has two low evaluations, the last at `h(2)`.
fn with_alerts() -> (Fixture, String, String) {
    let f = setup();
    let (open, counting) = (f.default_site(), f.new_site("east"));
    for hour in 0..3 {
        f.covered_of(CUSTOMER, &open, 10, TOTAL, h(hour));
        let percent = if hour == 0 { 90 } else { 10 };
        f.covered_of(CUSTOMER, &counting, percent, TOTAL, h(hour));
        f.evaluate(h(hour));
    }
    assert_eq!(f.alert(&open).1, Some(h(2)));
    assert_eq!(f.alert(&counting), (2, None));
    assert_eq!(f.feed(), [(h(2), low(&open, 10, 50))]);
    (f, open, counting)
}

#[test]
fn a_save_that_keeps_the_threshold_keeps_the_alerts() {
    let (f, ..) = with_alerts();
    let states = f.rows(STATE);
    f.save(h(2), |update| update.inactivity_multiplier += 1);
    f.save(h(2), |update| update.coverage_alert_percent = Some(50));
    f.save(h(2), |update| update.device_account_identification = true);
    // Turning device identification off keeps them too.
    f.save(h(2), |update| update.device_account_identification = false);
    assert_eq!(f.rows(STATE), states);
}

#[test]
fn a_changed_threshold_deletes_the_alerts_without_a_change() {
    let (f, open, counting) = with_alerts();
    let feed = f.feed();
    f.threshold(60);
    assert_eq!((f.count(STATE), f.feed()), (0, feed.clone()));
    for hour in 3..5 {
        f.evaluated(&open, 10, h(hour));
    }
    assert_eq!(f.feed(), feed);
    f.evaluated(&open, 10, h(5));
    let mut last = f.feed().split_off(1);
    last.sort_unstable_by_key(|(_, change)| *change != low(&open, 10, 60));
    assert_eq!(
        last,
        [(h(5), low(&open, 10, 60)), (h(5), low(&counting, 10, 60)),]
    );
    // Turned off, the alert is gone as well.
    f.threshold(0);
    assert_eq!((f.count(STATE), f.feed().len()), (0, 3));
}

#[test]
fn turning_identification_on_deletes_the_alerts_and_starts_the_7_days() {
    let (f, open, _) = with_alerts();
    let feed = f.feed();
    f.save(h(3), |update| update.device_account_identification = false);
    f.save(h(4), |update| update.device_account_identification = true);
    assert_eq!((f.count(STATE), f.feed()), (0, feed.clone()));
    let end = h(4) + 7 * DAY;
    f.evaluated(&open, 10, end - 1);
    assert_eq!(f.count(STATE), 0);
    for hour in 0..2 {
        f.evaluated(&open, 10, end + hour * HOUR);
    }
    assert_eq!(f.feed(), feed);
    f.evaluated(&open, 10, end + 2 * HOUR);
    assert_eq!(f.feed().last(), Some(&(end + 2 * HOUR, low(&open, 10, 50))));
}

#[test]
fn removing_a_site_deletes_its_alert_only() {
    let (f, open, removed) = with_alerts();
    f.evaluated(&open, 10, h(3));
    assert_eq!(f.alert(&removed).1, Some(h(3)));
    let (kept, feed) = (f.state(&open), f.feed());
    f.dai().remove_site(CUSTOMER, &removed, &h(3)).unwrap();
    assert_eq!((f.state(&removed), f.state(&open)), (None, kept));
    assert_eq!(f.feed(), feed);
    // Its daily rows stay for retention, and nothing reads them.
    let has_day = |f: &Fixture| f.daily(CUSTOMER).iter().any(|row| row.1 == removed);
    assert!(has_day(&f));
    let coverage = f.coverage(h(3));
    assert_eq!(coverage.sites.len(), 1);
    assert_eq!(coverage.sites[0].site, open);
    assert_eq!(f.subnets(&removed, h(3)), []);
    f.evaluate(h(4));
    assert_eq!(f.state(&removed), None);
    f.retention(START + 40 * DAY);
    assert!(!has_day(&f));
}

// ---- Writes at the same time ----

/// Returns a clock that evaluates [`CUSTOMER`] at `time` the first time it
/// is read, which a configuration write does once it has read the guard.
fn evaluating_clock(f: &Fixture, time: i64) -> impl Fn() -> Result<i64> {
    let evaluated = Cell::new(false);
    move || {
        if !evaluated.replace(true) {
            f.evaluate(time);
        }
        Ok(time)
    }
}

#[test]
fn a_settings_save_and_an_evaluation_do_not_cross() {
    // The save commits first: the evaluation runs again with its threshold.
    let (f, open, counting) = with_alerts();
    let feed = f.feed();
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        let stored = dai.settings(CUSTOMER).unwrap();
        let update = DaiSettingsUpdate {
            device_account_identification: true,
            observation_kinds: stored.enabled_observation_kinds(),
            inactivity_multiplier: stored.inactivity_multiplier,
            no_lease_inactivity_secs: stored.no_lease_inactivity_secs,
            evidence_aging_secs: stored.evidence_aging_secs,
            kerberos_preauth_realms: stored.kerberos_preauth_realms,
            coverage_alert_percent: Some(40),
            history_retention_days: None,
            host_kinds: None,
        };
        dai.set_settings(CUSTOMER, stored.revision, &update, &h(3))
            .unwrap();
    }));
    f.evaluate(h(3));
    assert_eq!(f.feed(), feed);
    assert_eq!(f.alert(&open), (1, None));
    assert_eq!(f.alert(&counting), (1, None));
    drop(f);

    // The evaluation commits first: the save deletes what it wrote.
    let (f, _, counting) = with_alerts();
    f.save_with(&evaluating_clock(&f, h(3)), |update| {
        update.coverage_alert_percent = Some(40);
    })
    .unwrap();
    assert_eq!(f.feed().last(), Some(&(h(3), low(&counting, 10, 50))));
    assert_eq!(f.count(STATE), 0);
}

#[test]
fn a_site_removal_and_an_evaluation_do_not_cross() {
    // The removal commits first.
    let (f, open, removed) = with_alerts();
    let feed = f.feed();
    let site = removed.clone();
    set_before_commit_hook(Box::new(move |db| {
        open_dai(db).remove_site(CUSTOMER, &site, &h(3)).unwrap();
    }));
    f.evaluate(h(3) + DAY);
    assert_eq!((f.state(&removed), f.feed()), (None, feed));
    // The evaluation that ran again has no row for it.
    let date = date_of(h(3) + DAY).unwrap();
    let sites: Vec<_> = f
        .daily(CUSTOMER)
        .into_iter()
        .filter(|row| row.0 == date)
        .map(|row| row.1)
        .collect();
    assert_eq!(sites, [open]);
    drop(f);

    // The evaluation commits first.
    let (f, _, removed) = with_alerts();
    let clock = evaluating_clock(&f, h(3));
    f.dai().remove_site(CUSTOMER, &removed, &clock).unwrap();
    assert_eq!(f.feed().last(), Some(&(h(3), low(&removed, 10, 50))));
    assert_eq!(f.state(&removed), None);
}

/// The families an evaluation writes.
const WRITTEN: [&str; 5] = [
    DAILY,
    STATE,
    super::super::super::DAI_CHANGE_FEED,
    super::super::super::DAI_CHANGE_FEED_HEADS,
    super::super::super::DAI_SITE_POLICY_GUARD,
];

/// Gives [`OTHER`] an open alert at `h(2)`.
fn alert_other(f: &Fixture) {
    let update = DaiSettingsUpdate {
        device_account_identification: true,
        observation_kinds: Vec::new(),
        inactivity_multiplier: 2,
        no_lease_inactivity_secs: 3600,
        evidence_aging_secs: 86_400,
        kerberos_preauth_realms: Vec::new(),
        coverage_alert_percent: None,
        history_retention_days: None,
        host_kinds: None,
    };
    f.dai().set_settings(OTHER, 0, &update, &NOON).unwrap();
    let site = f.store.ensure_default_site(OTHER).unwrap();
    for hour in 0..3 {
        f.covered_of(OTHER, &site, 10, TOTAL, h(hour));
        f.store.evaluate_dai_coverage(OTHER, h(hour)).unwrap();
    }
}

#[test]
fn a_customer_deletion_leaves_no_coverage_row_even_with_an_evaluation() {
    let evaluation: fn(&rocksdb::OptimisticTransactionDB) =
        |db| open_dai(db).evaluate_coverage(CUSTOMER, h(3)).unwrap();
    let deletion: fn(&rocksdb::OptimisticTransactionDB) =
        |db| open_dai(db).delete_customer(CUSTOMER, &[]).unwrap();
    // Alone; with an evaluation that commits during its last transaction;
    // and during an evaluation.
    for (hook, evaluating) in [
        (None, false),
        (Some(evaluation), false),
        (Some(deletion), true),
    ] {
        let (f, ..) = with_alerts();
        alert_other(&f);
        let others = WRITTEN.map(|family| f.rows_of(family, OTHER));
        for (family, rows) in WRITTEN.iter().zip(&others) {
            assert!(!rows.is_empty(), "{family}");
            assert!(!f.rows_of(family, CUSTOMER).is_empty(), "{family}");
        }
        if let Some(hook) = hook {
            set_before_commit_hook(Box::new(hook));
        }
        if evaluating {
            f.evaluate(h(3));
        } else {
            f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        }
        BEFORE_COMMIT.with(|cell| assert!(cell.borrow().is_none(), "the hook ran"));
        for family in WRITTEN {
            assert_eq!(f.rows_of(family, CUSTOMER), [], "{family}");
        }
        assert_eq!(WRITTEN.map(|family| f.rows_of(family, OTHER)), others);
        // A later evaluation finds no customer.
        f.evaluate(h(4));
        assert_eq!(f.rows_of(DAILY, CUSTOMER), []);
    }
}

// ---- The reads ----

#[test]
fn a_customer_without_rows_reads_as_empty() {
    let f = setup();
    assert_eq!(
        f.store.dai_coverage(OTHER, START).unwrap(),
        DaiCoverage {
            threshold: 50,
            sites: Vec::new()
        }
    );
    let site = f.default_site();
    assert_eq!(
        f.coverage(START).sites,
        [DaiSiteCoverage {
            site: site.clone(),
            counts: DaiCoverageCounts::default(),
            low_since: None,
            days: Vec::new(),
        }]
    );
    assert_eq!(f.subnets(&site, START), []);
    assert_eq!(f.subnets("nosite00", START), []);
}

#[test]
fn subnets_come_by_coverage_then_base_then_network() {
    let f = setup();
    let site = f.default_site();
    // The resolved and unresolved IPs of each subnet; 33 percent twice, by
    // two different ratios.
    let subnets = [
        ("10.0.4.0/24", 1, 2),
        ("10.0.3.0/24", 33, 66),
        ("10.0.2.0/24", 0, 1),
        ("10.0.6.0/24", 0, 2),
        ("10.0.1.0/24", 0, 1),
        ("10.0.5.0/24", 2, 0),
    ];
    let address = |network: ipnet::IpNet, n: u8| match network.network() {
        IpAddr::V4(net) => {
            let [a, b, c, _] = net.octets();
            IpAddr::from([a, b, c, n])
        }
        IpAddr::V6(net) => panic!("{net} is not IPv4"),
    };
    for (network, resolved, unresolved) in subnets {
        for n in 0..resolved + unresolved {
            let addr = address(network.parse().unwrap(), n);
            f.seen(CUSTOMER, &site, addr, START);
            if n < resolved {
                f.put(FIXED, &address_key(CUSTOMER, &site, addr), &Uuid::nil());
            }
        }
    }
    let found = f.subnets(&site, START);
    let expected = [
        ("10.0.6.0/24", 0, 2),
        ("10.0.1.0/24", 0, 1),
        ("10.0.2.0/24", 0, 1),
        ("10.0.3.0/24", 33, 66),
        ("10.0.4.0/24", 1, 2),
        ("10.0.5.0/24", 2, 0),
    ]
    .map(|(network, resolved, unresolved)| DaiSubnetCoverage {
        network: network.parse().unwrap(),
        counts: counts(resolved, unresolved),
    });
    assert_eq!(found, expected);
    // They add up to the counts of the site.
    let total = f.counts(&site, START);
    let resolved: u64 = found.iter().map(|subnet| subnet.counts.resolved()).sum();
    let base: u64 = found.iter().map(|subnet| subnet.counts.base()).sum();
    assert_eq!((resolved, base), (total.resolved(), total.base()));

    // One shared IP of a subnet with others counts there.
    f.share(&site, &["10.0.5.0"], NOON);
    let found = f.subnets(&site, START);
    assert_eq!(found.len(), expected.len());
    assert_eq!(
        found.last().unwrap().counts,
        DaiCoverageCounts {
            shared: 1,
            ..counts(1, 0)
        }
    );
}

#[test]
fn subnets_without_a_percentage_come_last_by_network() {
    let f = setup();
    let site = f.default_site();
    let (shared, pool) = ("10.0.1.1", "10.0.2.1");
    let more_shared = ["10.0.3.1", "10.0.3.2"];
    let shared_v6 = "fd00::1";
    // Resolved to a device when last seen, and declared shared afterwards.
    f.applied(A, &Lease::ack(t(10), shared, 1));
    f.observed(
        A,
        &vpn("pool", t(10), DaiAcctStatus::Start, pool),
        t(10),
        t(10),
    );
    let (resolved, unresolved) = ("10.0.8.1", "10.0.9.1");
    f.put(
        FIXED,
        &address_key(CUSTOMER, &site, ip(resolved)),
        &Uuid::nil(),
    );
    for addr in [
        shared,
        pool,
        more_shared[0],
        more_shared[1],
        shared_v6,
        resolved,
        unresolved,
    ] {
        f.seen(CUSTOMER, &site, ip(addr), t(60));
    }
    f.share(
        &site,
        &[shared, more_shared[0], more_shared[1], shared_v6],
        t(70),
    );

    let found = f.subnets(&site, m(5));
    let left_out = |shared, account_only| DaiCoverageCounts {
        shared,
        account_only,
        ..DaiCoverageCounts::default()
    };
    // The larger number of left-out IPs does not come first. The `IPv6` network is
    // not visible, and so not listed.
    let expected = [
        ("10.0.9.0/24", counts(0, 1), Some(0)),
        ("10.0.8.0/24", counts(1, 0), Some(100)),
        ("10.0.1.0/24", left_out(1, 0), None),
        ("10.0.2.0/24", left_out(0, 1), None),
        ("10.0.3.0/24", left_out(2, 0), None),
    ];
    let found: Vec<_> = found
        .into_iter()
        .map(|subnet| (subnet.network, subnet.counts, subnet.counts.percent()))
        .collect();
    assert_eq!(
        found,
        expected.map(|(network, counts, percent)| (network.parse().unwrap(), counts, percent))
    );
}

#[test]
fn at_most_256_subnets_are_returned() {
    let f = setup();
    let site = f.default_site();
    // The first 20 of 300 are resolved, so the last ones in order.
    for n in 0..300_u16 {
        let [high, low] = n.to_be_bytes();
        let addr = IpAddr::from([10, high, low, 1]);
        f.seen(CUSTOMER, &site, addr, START);
        if n < 20 {
            f.put(FIXED, &address_key(CUSTOMER, &site, addr), &Uuid::nil());
        }
    }
    let found = f.subnets(&site, START);
    assert_eq!(found.len(), DAI_COVERAGE_MAX_SUBNETS);
    assert_eq!(DAI_COVERAGE_MAX_SUBNETS, 256);
    assert_eq!(found[0].network, "10.0.20.0/24".parse().unwrap());
    assert!(found.iter().all(|subnet| subnet.counts == counts(0, 1)));
    assert!(found.is_sorted_by_key(|subnet| subnet.network));
}

#[test]
fn the_limit_cuts_subnets_without_a_percentage_first() {
    let f = setup();
    let site = f.default_site();
    // The first 10 by network are shared; 250 others are unresolved.
    let shared: Vec<String> = (0..10).map(|n| format!("10.0.{n}.1")).collect();
    let shared: Vec<&str> = shared.iter().map(String::as_str).collect();
    f.share(&site, &shared, NOON);
    for addr in &shared {
        f.seen(CUSTOMER, &site, ip(addr), START);
    }
    for n in 0..250 {
        f.seen(CUSTOMER, &site, IpAddr::from([10, 1, n, 1]), START);
    }
    let found = f.subnets(&site, START);
    assert_eq!(found.len(), DAI_COVERAGE_MAX_SUBNETS);
    let (with, without) = found.split_at(250);
    assert!(with.iter().all(|subnet| subnet.counts == counts(0, 1)));
    // The last 4 by network of the 10 are cut.
    let networks: Vec<_> = without
        .iter()
        .map(|subnet| {
            assert_eq!((subnet.counts.shared, subnet.counts.percent()), (1, None));
            subnet.network.to_string()
        })
        .collect();
    let expected: Vec<_> = (0..6).map(|n| format!("10.0.{n}.0/24")).collect();
    assert_eq!(networks, expected);
}

#[test]
fn a_restored_store_keeps_its_coverage() {
    let (mut f, ..) = with_alerts();
    let rows = (f.rows(DAILY), f.rows(STATE));
    Rc::get_mut(&mut f.store).unwrap().backup(true, 1).unwrap();
    f.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!((f.count(DAILY), f.count(STATE)), (0, 0));
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.restore_from_latest_backup().unwrap();
    assert_eq!((f.rows(DAILY), f.rows(STATE)), rows);
}
