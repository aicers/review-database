//! Lists of alerts, open, closed and by time of opening.

use AlertLevel::{Critical, Warning};
use Direction::{Forward, Reverse};

use super::*;

fn scope(customers: Option<&[u32]>, without_customer: bool) -> AlertScope {
    AlertScope {
        customers: customers.map(|ids| ids.iter().copied().collect()),
        without_customer,
    }
}

const SCOPES: [(Option<&[u32]>, bool); 8] = [
    (None, true),
    (None, false),
    (Some(&[]), true),
    (Some(&[]), false),
    (Some(&[1]), false),
    (Some(&[1]), true),
    (Some(&[1, 2, 3]), false),
    (Some(&[2, 300]), true),
];

fn in_scope((customers, without): (Option<&[u32]>, bool), alert: &Alert) -> bool {
    match alert.customer_id {
        None => without,
        Some(id) => customers.is_none_or(|ids| ids.contains(&id)),
    }
}

/// Alerts of several customers, hosts, kinds and levels, open and closed, of which
/// many opened or closed at the same time.
fn fill(table: &AlertTable<'_>) -> Vec<Alert> {
    for at in 0..120_i64 {
        let host = format!("h{}", at % 4);
        let customer_id =
            [None, Some(1), Some(2), Some(300), Some(1)][usize::try_from(at % 5).unwrap()];
        let condition = match at % 3 {
            0 => disk(&host, &format!("/{at}")),
            1 => AlertCondition::LinkDown {
                port: port(&host, "s", &at.to_string()),
            },
            _ => customer_id.map_or_else(
                || cpu(&format!("only-{at}")),
                |id| watched_channel(id, u32::try_from(at).unwrap()),
            ),
        };
        let opened = T + (at * 7 % 40) / 4;
        let new = NewAlert {
            customer_id,
            opened,
            ..new_alert(condition)
        };
        let number = table.open_alert(&new).unwrap();
        if at % 2 == 0 {
            table.change(number, opened, &level(Critical)).unwrap();
            table.change(number, opened, &level(Warning)).unwrap();
        }
        if at % 7 != 0 {
            let time = opened + at % 6;
            table
                .close(number, time, AlertCloseReason::Recovered)
                .unwrap();
        }
    }
    (1..=120)
        .map(|number| table.get(number).unwrap().unwrap().0)
        .collect()
}

#[test]
fn open_alerts_of_a_scope() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    assert_eq!(table.open_alerts(&AlertScope::all()).unwrap(), Vec::new());
    let mut all = fill(&table);
    all.sort_by_key(Alert::position);
    for of in SCOPES {
        let expected: Vec<_> = all
            .iter()
            .filter(|alert| alert.closed.is_none() && in_scope(of, alert))
            .cloned()
            .collect();
        assert_eq!(table.open_alerts(&scope(of.0, of.1)).unwrap(), expected);
    }
}

#[test]
fn closed_alerts_by_time_of_closing() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let mut all = fill(&table);
    all.retain(|alert| alert.closed.is_some());
    all.sort_by_key(|alert| std::cmp::Reverse((alert.closed.unwrap().time, alert.number)));
    for of in SCOPES {
        for after in [i64::MIN, T - 1, T, T + 5, T + 14, i64::MAX] {
            let expected: Vec<_> = all
                .iter()
                .filter(|alert| alert.closed.unwrap().time > after && in_scope(of, alert))
                .cloned()
                .collect();
            let scope = scope(of.0, of.1);
            let closed = table.closed_alerts(&scope, after, usize::MAX).unwrap();
            assert_eq!(closed, expected, "{of:?} {after}");
            for limit in [0, 1, 5] {
                let closed = table.closed_alerts(&scope, after, limit).unwrap();
                assert_eq!(closed, expected[..limit.min(expected.len())]);
            }
        }
    }
}

#[test]
fn the_alert_that_closed_last_comes_first_however_long_ago_it_opened() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let old = open_at(&table, "old", None, T - 30 * 24 * HOUR);
    let recent = [("a", T), ("b", T)].map(|(host, opened)| open_at(&table, host, None, opened));
    let open = open_at(&table, "open", None, T);
    for number in recent {
        table
            .close(number, T + 1, AlertCloseReason::Recovered)
            .unwrap();
    }
    table
        .close(old, T + 2, AlertCloseReason::Recovered)
        .unwrap();
    let closed = table.closed_alerts(&AlertScope::all(), 0, 10).unwrap();
    assert_eq!(numbers(&closed), [old, recent[1], recent[0]]);
    assert!(!numbers(&closed).contains(&open));
}

/// Every combination of the filters, in both directions and in pages.
#[test]
fn filters_and_pages() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let mut all = fill(&table);
    all.sort_by_key(Alert::position);

    let hosts = |names: &[&str]| Some(names.iter().map(ToString::to_string).collect());
    let kinds = |kinds: &[AlertKind]| Some(kinds.iter().copied().collect());
    let mut nonempty = 0;
    for of in SCOPES {
        for period in [
            None,
            Some(T + 3..T + 5),
            Some(T..T + 1),
            Some(T + 9..i64::MAX),
        ] {
            for hosts in [None, hosts(&["h1"]), hosts(&["h0", "h2", "none"])] {
                for kinds in [
                    None,
                    kinds(&[AlertKind::LinkDown]),
                    kinds(&[AlertKind::NoTraffic, AlertKind::DiskUsage]),
                ] {
                    for highest_level in [None, Some(Warning), Some(Critical)] {
                        let filter = AlertFilter {
                            scope: scope(of.0, of.1),
                            period: period.clone(),
                            hosts: hosts.clone(),
                            kinds: kinds.clone(),
                            highest_level,
                        };
                        let expected: Vec<_> = all
                            .iter()
                            .filter(|alert| in_scope(of, alert) && matches(&filter, alert))
                            .map(|alert| alert.number)
                            .collect();
                        nonempty += usize::from(!expected.is_empty());
                        assert_pages(&table, &filter, &expected);
                    }
                }
            }
        }
    }
    assert!(nonempty > 300, "the filters leave something: {nonempty}");
}

/// An alert for overdue sets or deltas has no host, and one for large data has.
#[test]
fn filters_of_alerts_about_the_backups() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let open = |condition| table.open_alert(&new_alert(condition)).unwrap();
    let last_completed = Some(T);
    let cpu = open(cpu("h"));
    let set = open(AlertCondition::BackupSetOverdue { last_completed });
    let delta = open(AlertCondition::BackupDeltaOverdue { last_completed });
    let [evidence, agent, other] = [
        ("h", BackupData::Evidence),
        ("h", BackupData::InvestigationAgent),
        ("h2", BackupData::Evidence),
    ]
    .map(|(host, data)| open(incomplete(host, data, None)));

    let all = AlertFilter::new(AlertScope::all());
    for (kind, expected) in [
        (AlertKind::BackupSetOverdue, vec![set]),
        (AlertKind::BackupDeltaOverdue, vec![delta]),
        (
            AlertKind::BackupDataIncomplete,
            vec![evidence, agent, other],
        ),
    ] {
        let filter = AlertFilter {
            kinds: Some(BTreeSet::from([kind])),
            ..all.clone()
        };
        assert_pages(&table, &filter, &expected);
    }
    for (host, expected) in [
        ("h", vec![cpu, evidence, agent]),
        ("h2", vec![other]),
        ("", vec![]),
    ] {
        let filter = AlertFilter {
            hosts: Some(BTreeSet::from([host.to_string()])),
            ..all.clone()
        };
        assert_pages(&table, &filter, &expected);
    }
}

/// The filters but the scope, written another way than the table does: an alert is
/// open at each time from its opening until before its closing, and at least at its
/// opening.
fn matches(filter: &AlertFilter, alert: &Alert) -> bool {
    let in_period = filter.period.as_ref().is_none_or(|period| {
        let closed = alert.closed.map_or(i64::MAX, |closing| closing.time);
        let closed = closed.max(alert.opened + 1);
        period.start.max(alert.opened) < period.end.min(closed)
    });
    let host = alert.condition.host().map(ToString::to_string);
    let on_host = match (&filter.hosts, host) {
        (None, _) => true,
        (Some(hosts), Some(host)) => hosts.contains(&host),
        (Some(_), None) => false,
    };
    in_period
        && on_host
        && filter
            .kinds
            .as_ref()
            .is_none_or(|kinds| kinds.contains(&alert.condition.kind()))
        && filter
            .highest_level
            .is_none_or(|level| alert.highest_level == level)
}

fn assert_pages(table: &AlertTable<'_>, filter: &AlertFilter, expected: &[u64]) {
    for direction in [Forward, Reverse] {
        let mut expected = expected.to_vec();
        if matches!(direction, Reverse) {
            expected.reverse();
        }
        let list = |after, limit| table.list(filter, direction, after, limit).unwrap();
        assert_eq!(numbers(&list(None, usize::MAX)), expected, "{filter:?}");
        let mut read = Vec::new();
        let mut after = None;
        loop {
            let page = list(after, 9);
            read.extend(numbers(&page));
            if page.len() < 9 {
                break;
            }
            after = page.last().map(Alert::position);
        }
        assert_eq!(read, expected, "{filter:?}");
    }
}

/// An alert from 10 to 20, one that is open, and one that closed as it opened.
#[test]
fn a_period_that_touches_an_alert() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let closed = open_at(&table, "closed", None, T + 10);
    let open = open_at(&table, "open", None, T + 10);
    let short = open_at(&table, "short", None, T + 10);
    for (number, time) in [(closed, T + 20), (short, T + 10)] {
        table
            .close(number, time, AlertCloseReason::Recovered)
            .unwrap();
    }
    for (start, end, expected) in [
        (0, 10, vec![]),
        (0, 11, vec![closed, open, short]),
        (10, 11, vec![closed, open, short]),
        (11, 12, vec![closed, open]),
        (19, 30, vec![closed, open]),
        (20, 30, vec![open]),
        (12, 12, vec![]),
        (13, 12, vec![]),
    ] {
        let filter = AlertFilter {
            period: Some(T + start..T + end),
            ..AlertFilter::new(AlertScope::all())
        };
        assert_pages(&table, &filter, &expected);
    }
}

#[test]
fn a_limit_of_no_alerts_and_times_at_the_limits() {
    let test = TestStore::new();
    let table = test.store().alerts_map();
    let first = open_at(&table, "first", Some(1), i64::MIN);
    let last = open_at(&table, "last", Some(1), i64::MAX);
    table
        .close(last, i64::MAX, AlertCloseReason::Recovered)
        .unwrap();
    for scope in [AlertScope::all(), AlertScope::of([1])] {
        let filter = AlertFilter::new(scope.clone());
        assert_pages(&table, &filter, &[first, last]);
        assert_eq!(table.list(&filter, Forward, None, 0).unwrap(), Vec::new());
        let closed = table.closed_alerts(&scope, i64::MAX - 1, 5).unwrap();
        assert_eq!(numbers(&closed), [last]);
        assert_eq!(
            table.closed_alerts(&scope, i64::MAX, 5).unwrap(),
            Vec::new()
        );
    }
    assert_eq!(table.events(u64::MAX, 5).unwrap(), Vec::new());
}
