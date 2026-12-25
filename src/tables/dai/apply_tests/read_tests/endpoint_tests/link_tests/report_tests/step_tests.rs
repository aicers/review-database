//! Tests of the step that stores the reports: the addresses that count, their
//! site, the time they apply at, the rows and what confirms them.

use super::*;
use crate::{DaiNetworkSite, tables::DAI_UNKNOWN_SITE_ADDRESSES};

/// Returns whether a report of `addr` by endpoint 1, whose interface table of
/// minute 0 has the rows `rows`, counts at minute `time`.
fn counts_with(rows: &[Nic], addr: &str, time: i64) -> bool {
    let mut w = office();
    w.joins(1, rows, 0);
    w.told(1, addr, time, time);
    w.apply_at(&[1], time);
    !w.rows_at(addr).is_empty()
}

// ---- Which addresses count ----

#[test]
fn the_type_of_the_interface_decides_whether_its_address_counts() {
    let nic = |kind, default_route| Nic {
        kind,
        default_route,
        ..wired(1, X)
    };
    for (kind, counts, on_default_route) in [
        ("ethernet", true, true),
        ("wifi", true, true),
        ("ppp", true, true),
        ("tunnel", true, true),
        ("virtual", false, true),
        ("loopback", false, false),
        ("Ethernet", false, false),
        ("", false, false),
    ] {
        for route in [None, Some(false)] {
            assert_eq!(counts_with(&[nic(kind, route)], X, 10), counts, "{kind}");
        }
        let found = counts_with(&[nic(kind, Some(true))], X, 10);
        assert_eq!(found, on_default_route, "{kind}");
    }
    // One of several rows with the address is enough.
    let rows = [nic("virtual", None), nic("tunnel", None)];
    assert!(counts_with(&rows, X, 10));
}

#[test]
fn a_temporary_ipv6_address_counts_by_its_subnet() {
    let v6 = |kind| Nic {
        kind,
        default_route: None,
        ..wired(1, "fd00::1")
    };
    for (kind, addr, counts) in [
        (LAN, "fd00::1", true),
        (LAN, "fd00::ffff:1", true),
        (LAN, "fd00:0:0:1::1", false),
        ("virtual", "fd00::ffff:1", false),
    ] {
        assert_eq!(counts_with(&[v6(kind)], addr, 10), counts, "{kind} {addr}");
    }
    // Not by an address of the other family.
    assert!(!counts_with(&[wired(1, X)], "fd00::1", 10));
}

#[test]
fn an_ipv4_address_missing_from_the_table_counts_only_before_it_was_taken() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 30);
    // It moves to another address, which a new table has.
    w.nics(1, &[wired(1, Y)], 40);
    w.told(1, X, 10, 38);
    w.told(1, Y, 40, 40);
    // Its last report is from before the new table, and counts after it too.
    w.told(1, Y, 40, 46);
    w.apply_at(&[1], 46);
    assert_eq!(w.rows_at(Y), [(1, 46, 46, false, None)]);
    assert_eq!(w.rows_at(X), [(1, 10, 38, false, None)]);

    // A report of a time after it does not count, and is looked at again.
    drop(w);
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.told(1, Y, 10, 10);
    w.apply_at(&[1], 10);
    assert_eq!(w.rows_at(Y), []);
    w.nics(1, &[wired(1, Y)], 20);
    w.told(1, Y, 10, 20);
    w.apply_at(&[1], 20);
    assert_eq!(w.rows_at(Y), [(1, 20, 20, false, None)]);
}

#[test]
fn an_old_table_does_not_decide() {
    // Both sides of 3 hours, for an address the table does not have.
    for (time, counts) in [(180, false), (181, true)] {
        assert_eq!(counts_with(&[wired(1, X)], Y, time), counts, "{time}");
        // And for one it has, but which does not count by it.
        let bridge = Nic {
            kind: "virtual",
            default_route: None,
            ..wired(1, X)
        };
        assert_eq!(counts_with(&[bridge], X, time), counts, "{time}");
    }
}

#[test]
fn without_a_fresh_table_an_address_others_report_too_does_not_count() {
    // Endpoint 2 reports it as well: on the same device, on another, on none.
    for (place, counts) in [("same", true), ("other", false), ("none", false)] {
        // Its period covers the apply time or not.
        for (first, last, overlaps) in [(190, 210, true), (150, 199, false), (201, 220, false)] {
            let mut w = office();
            let device = w.joins(1, &[wired(1, X)], 0);
            match place {
                "same" => {
                    w.report(2, own_hw(2), m(0));
                    w.put_on(2, device, m(0));
                }
                "other" => {
                    w.joins(2, &[wired(2, Y)], 0);
                }
                _ => w.report(2, own_hw(2), m(0)),
            }
            w.told(2, X, first, last);
            w.told(1, X, 190, 200);
            w.apply_at(&[1], 200);
            let expected = counts || !overlaps;
            assert_eq!(!w.rows_at(X).is_empty(), expected, "{place} {first}");
        }
    }
}

#[test]
fn an_endpoint_whose_key_counts_as_duplicated_reports_nothing() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 40);
    let rows = w.rows_at(X);
    assert_eq!(rows, [(1, 10, 30, false, None)]);
    let at = m(50);
    w.store.record_dai_duplicate_key(id(1), at, at).unwrap();
    w.told(1, X, 10, 60);
    w.apply_at(&[1], 60);
    assert_eq!(w.rows_at(X), [(1, 10, 30, false, Some(RowEnd::LeftOut))]);
    let day = 24 * 60;
    // The reports from before the end of the mark are left out, and the table
    // from before it decides nothing any more.
    w.told(1, X, 10, 50 + day);
    w.apply_at(&[1], 49 + day);
    assert_eq!(w.rows_at(X).len(), 1);
    w.apply_at(&[1], 50 + day);
    assert_eq!(w.rows_at(X)[1], (1, 50 + day, 50 + day, false, None));
}

// ---- The site ----

#[test]
fn only_an_internal_address_counts() {
    let mut w = office();
    let external = "203.0.113.5";
    w.joins(1, &[wired(1, external)], 0);
    w.told(1, external, 0, 60);
    w.apply_at(&[1], 10);
    assert_eq!(w.count(DAI_HOST_EVIDENCE), 0);
    assert_eq!(w.count(DAI_UNKNOWN_SITE_ADDRESSES), 0);
    w.assert_replays_write_nothing(m(10) + APPLY_DELAY);
}

/// Gives [`CUSTOMER`] a second site in use and returns the two.
fn two_sites(w: &World) -> [String; 2] {
    let default = w.site();
    let east = w
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &(NOON - DAY))
        .unwrap();
    [default, east]
}

fn network_to(w: &World, site: Option<&str>) {
    let rows: Vec<DaiNetworkSite> = site
        .map(|site| DaiNetworkSite {
            network: "10.0.0.0/8".parse().unwrap(),
            server: None,
            site: site.to_string(),
        })
        .into_iter()
        .collect();
    let revision = w.store.dai_network_sites(CUSTOMER).unwrap().revision;
    w.store
        .replace_dai_network_sites(CUSTOMER, revision, &rows)
        .unwrap();
}

/// Returns the site, start and end of each row and of each binding at [`X`].
fn sites_of(w: &World) -> [Vec<(String, i64, i64)>; 2] {
    let rows = w
        .rows_of(DAI_HOST_EVIDENCE, CUSTOMER)
        .into_iter()
        .map(|(key, value)| {
            let (_, site, _, first) = decode_host_evidence_key(&key).unwrap();
            let row: HostEvidenceRow = deserialize(&value).unwrap();
            (site, minute(first), minute(row.last))
        });
    let bindings = w.binding_rows(CUSTOMER).into_iter();
    let bindings =
        bindings.map(|(site, _, start, row)| (site, minute(start), minute(row.effective_end())));
    let mut found = [rows.collect::<Vec<_>>(), bindings.collect()];
    for list in &mut found {
        list.sort_unstable_by_key(|(_, start, _)| *start);
    }
    found
}

#[test]
fn an_address_without_a_site_is_left_out_and_never_filled_in() {
    let mut w = office();
    let [_, east] = two_sites(&w);
    w.joins(1, &[wired(1, X)], 0);
    w.told(1, X, 0, 10);
    w.apply_at(&[1], 10);
    assert_eq!(w.count(DAI_HOST_EVIDENCE), 0);
    let recorded = |w: &World| -> Vec<i64> {
        w.rows_of(DAI_UNKNOWN_SITE_ADDRESSES, CUSTOMER)
            .into_iter()
            .map(|(_, value)| minute(deserialize(&value).unwrap()))
            .collect()
    };
    assert_eq!(recorded(&w), [25]);
    // It is written again at most every 15 minutes.
    let written = w.written();
    for time in [12, 20, 25] {
        w.told(1, X, 0, time);
        let told = w.written();
        w.apply_at(&[1], time);
        assert_eq!(w.written(), told, "{time}");
    }
    assert!(w.written() > written);
    w.told(1, X, 0, 26);
    w.apply_at(&[1], 26);
    assert_eq!(recorded(&w), [41]);
    // Known later, it starts then.
    network_to(&w, Some(&east));
    w.told(1, X, 0, 30);
    w.apply_at(&[1], 30);
    assert_eq!(sites_of(&w)[0], [(east.clone(), 30, 30)]);
    // Unknown again in between, the row is not continued.
    w.told(1, X, 0, 46);
    w.apply_at(&[1], 46);
    network_to(&w, None);
    w.told(1, X, 0, 50);
    w.apply_at(&[1], 50);
    assert_eq!(w.rows_at(X), [(1, 30, 46, false, Some(RowEnd::LeftOut))]);
    network_to(&w, Some(&east));
    w.told(1, X, 0, 65);
    w.apply_at(&[1], 65);
    let [rows, bindings] = sites_of(&w);
    assert_eq!(rows, [(east.clone(), 30, 46), (east.clone(), 65, 65)]);
    // The binding was still open.
    assert_eq!(bindings, [(east, 30, 125)]);
}

#[test]
fn an_address_at_another_site_closes_the_binding_at_the_old_one() {
    for shared in [false, true] {
        let mut w = office();
        let [default, east] = two_sites(&w);
        network_to(&w, Some(&default));
        let device = w.joins(1, &[wired(1, X)], 0);
        w.reports(1, X, 10, 40);
        if shared {
            // Another endpoint of the device is still there.
            w.report(2, own_hw(2), m(0));
            w.put_on(2, device, m(0));
            w.nics(2, &[wired(1, X)], 0);
            w.told(2, X, 40, 40);
            w.apply_at(&[2], 40);
        }
        network_to(&w, Some(&east));
        w.told(1, X, 10, 45);
        w.apply_at(&[1], 45);
        let left_at = if shared { 100 } else { 45 };
        let expected = [(default.clone(), 10, left_at), (east.clone(), 45, 105)];
        assert_eq!(sites_of(&w)[1], expected, "{shared}");
        let row = w
            .rows_at(X)
            .into_iter()
            .find(|row| (row.0, row.1) == (1, 10))
            .unwrap();
        assert_eq!(row.4, Some(RowEnd::Moved(m(45))));
        // A recomputation keeps this end, and evidence that arrives late.
        for _ in 0..2 {
            w.recompute_at(X);
            assert_eq!(sites_of(&w)[1], expected, "{shared}");
        }
        w.assert_replays_write_nothing(m(45) + APPLY_DELAY);
        // Back again, a new row starts.
        network_to(&w, Some(&default));
        w.told(1, X, 10, 50);
        w.apply_at(&[1], 50);
        assert_eq!(sites_of(&w)[0].len(), if shared { 4 } else { 3 });
    }
}

#[test]
fn an_address_whose_site_was_unknown_in_between_leaves_the_old_site_too() {
    // The binding at the old site ends by itself an hour after the last report.
    for (known, ends) in [(50, 50), (89, 89), (91, 90)] {
        let mut w = office();
        let [default, east] = two_sites(&w);
        network_to(&w, Some(&default));
        w.joins(1, &[wired(1, X)], 0);
        w.reports(1, X, 10, 40);
        assert_eq!(w.rows_at(X), [(1, 10, 30, false, None)]);
        network_to(&w, None);
        w.told(1, X, 10, 45);
        w.apply_at(&[1], 45);
        assert_eq!(w.rows_at(X), [(1, 10, 30, false, Some(RowEnd::LeftOut))]);
        network_to(&w, Some(&east));
        w.told(1, X, 10, known);
        w.apply_at(&[1], known);
        let expected = [(default, 10, ends), (east, known, known + 60)];
        assert_eq!(sites_of(&w)[1], expected, "{known}");
        w.recompute_at(X);
        assert_eq!(sites_of(&w)[1], expected, "{known}");
        w.assert_replays_write_nothing(m(known) + APPLY_DELAY);
    }
}

#[test]
fn a_binding_ends_when_the_site_changes_right_after_a_later_report() {
    let mut w = office();
    let [default, east] = two_sites(&w);
    network_to(&w, Some(&default));
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 20);
    // Evidence that binds nothing raises the time the next report applies at.
    let release = Lease {
        msg: DaiDhcpMsg::Release,
        ..lease(9, X, 38, 60)
    };
    w.applied(A, &release);
    w.told(1, X, 10, 40);
    w.apply_at(&[1], 30);
    assert_eq!(w.rows_at(X), [(1, 10, 38, false, None)]);
    network_to(&w, Some(&east));
    w.apply_at(&[1], 35);
    let expected = [(default, 10, 38), (east, 35, 95)];
    assert_eq!(sites_of(&w)[1], expected);
    w.recompute_at(X);
    assert_eq!(sites_of(&w)[1], expected);
    w.assert_replays_write_nothing(m(35) + APPLY_DELAY);
}

#[test]
fn a_recomputation_replays_a_move_after_the_last_report_of_its_time() {
    // Both have the same key. A sort that is not stable swaps them at some of
    // these lengths, and the report would open a binding again.
    let w = office();
    let device = w.device_of_mac(1);
    w.report(1, own_hw(1), m(0));
    w.put_on(1, device, m(0));
    let site = w.site();
    let dai = w.dai();
    for quarters in 5..=12 {
        let addr: &'static str = format!("10.0.1.{quarters}").leak();
        let left = 10 + quarters * 15 + 3;
        let (back, last) = (left + 15, left + 15 + 16 * 15);
        // A release binds nothing, but is replayed.
        for time in (11..left).chain(back + 1..last).step_by(5) {
            let release = Lease {
                msg: DaiDhcpMsg::Release,
                ..lease(9, addr, time, 60)
            };
            w.applied(A, &release);
        }
        let row = |first, last, end| Report {
            endpoint: id(1),
            first: m(first),
            last: m(last),
            confirmed: false,
            end,
            extends_after: None,
        };
        dai.write(|txn| {
            let address = (CUSTOMER, site.as_str(), ip(addr));
            let moved = Some(RowEnd::Moved(m(left)));
            dai.put_report(txn, address, &row(10, left, moved))?;
            dai.put_report(txn, address, &row(back, last, None))
        })
        .unwrap();
        w.recompute_at(addr);
        let expected = [(10, left, SELF, device), (back, last + 60, SELF, device)];
        assert_eq!(w.held(addr), expected, "{quarters}");
    }
}

// ---- When a report applies ----

#[test]
fn reports_apply_fifteen_minutes_late() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -60);
    w.told(1, X, 10, 30);
    w.process(&[1], m(25) - 1);
    assert_eq!(w.rows_at(X), []);
    w.process(&[1], m(25));
    assert_eq!(w.rows_at(X), [(1, 10, 10, false, None)]);
}

#[test]
fn reports_apply_no_earlier_than_the_evidence_applied_before() {
    // The latest evidence is from before and after the 15 minutes.
    for (evidence, applied) in [(5, 20), (20, 20), (28, 28)] {
        let mut w = office();
        w.joins(1, &[wired(1, X)], 0);
        w.arp(1, X, evidence);
        w.told(1, X, 10, 30);
        w.process(&[1], m(35));
        assert_eq!(w.rows_at(X), [(1, applied, applied, true, None)]);
        w.assert_replays_write_nothing(m(35));
    }
    // Later than the last report: nothing covers the time.
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.arp(1, X, 32);
    w.told(1, X, 10, 30);
    w.process(&[1], m(35));
    assert_eq!(w.rows_at(X), []);
}

#[test]
fn reports_apply_also_where_a_sensor_sees_the_address_all_the_time() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    for time in (10..=120).step_by(5) {
        // Six minutes later the evidence is there.
        w.told(1, X, 10, time + 5);
        w.arp(1, X, time);
        w.process(&[1], m(time + 6));
    }
    let [(1, 10, last, true, None)] = w.rows_at(X)[..] else {
        panic!("{:?}", w.rows_at(X));
    };
    assert!(last >= 105, "{last}");
    assert_eq!(w.held(X), [(10, 180, Kind::ArpPair, device)]);
    w.assert_recomputes(X);
}

#[test]
fn a_period_that_ended_only_extends_what_is_there() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 35);
    assert_eq!(w.rows_at(X), [(1, 10, 30, false, None)]);
    // It ends at minute 38, which is applied once 15 minutes are over.
    w.told(1, X, 10, 38);
    w.apply_at(&[1], 45);
    assert_eq!(w.rows_at(X), [(1, 10, 30, false, None)]);
    w.apply_at(&[1], 46);
    assert_eq!(w.rows_at(X), [(1, 10, 38, false, None)]);
    assert_eq!(w.held(X), [(10, 98, SELF, device)]);
    w.assert_replays_write_nothing(m(46) + APPLY_DELAY);

    // One without a row gets none, and no binding.
    w.told(1, Y, 40, 42);
    w.nics(1, &[wired(1, X), wired(1, Y)], 40);
    w.apply_at(&[1], 60);
    assert_eq!((w.rows_at(Y), w.held(Y)), (vec![], vec![]));
}

/// Returns a world in which endpoint 1 reports [`X`] from minute 0 to `reported`
/// and last at `end`, applied once it is over, while a sensor gives the address
/// to device 2 until it releases it at `released`.
fn ended_after_a_release(reported: i64, released: i64, end: i64) -> World {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.applied(A, &lease(2, X, -5, 3600));
    for time in 0..=end {
        if time == released {
            let release = Lease {
                msg: DaiDhcpMsg::Release,
                ..lease(2, X, released, 3600)
            };
            w.applied(A, &release);
        }
        if time <= reported && time % 5 == 0 {
            w.told(1, X, 0, time);
            w.apply_at(&[1], time);
        }
    }
    w.told(1, X, 0, end);
    w.apply_at(&[1], end + 8);
    w
}

#[test]
fn a_recomputation_opens_nothing_for_the_end_of_a_period_either() {
    // The sensor's binding ends between the last report applied and the end of the
    // period, also with a quarter of an hour of the row in between.
    for (reported, released, end) in [(0, 10, 12), (0, 5, 15), (20, 25, 32)] {
        let w = ended_after_a_release(reported, released, end);
        let context = format!("{reported} {released} {end}");
        assert_eq!(w.rows_at(X), [(1, 0, end, false, None)], "{context}");
        let expected = [(-5, released, Kind::DhcpLease, w.owner(2))];
        assert_eq!(w.held(X), expected, "{context}");
        w.recompute_at(X);
        assert_eq!(w.held(X), expected, "{context}");

        // Nor does one that late evidence causes, which confirms the end alone.
        w.arp(1, X, released - 1);
        let rows = [(1, 0, reported, false, None), (1, end, end, true, None)];
        assert_eq!(w.rows_at(X), rows, "{context}");
        assert_eq!(w.held(X), expected, "{context}");
    }
}

#[test]
fn a_recomputation_keeps_the_last_report_before_the_end_of_a_period() {
    // The report at 20 opens a binding, which the end of the period extends.
    let w = ended_after_a_release(20, 17, 32);
    let expected = [
        (-5, 17, Kind::DhcpLease, w.owner(2)),
        (20, 92, SELF, w.device_of(1).unwrap()),
    ];
    assert_eq!(w.held(X), expected);
    w.recompute_at(X);
    assert_eq!(w.held(X), expected);
}

#[test]
fn an_endpoint_that_is_back_after_the_end_of_a_period_reports_all_of_its_row() {
    let mut w = ended_after_a_release(20, 25, 32);
    let device = w.device_of(1).unwrap();
    w.reports(1, X, 50, 60);
    assert_eq!(w.rows_at(X), [(1, 0, 50, false, None)]);
    let expected = [
        (-5, 25, Kind::DhcpLease, w.owner(2)),
        (30, 110, SELF, device),
    ];
    assert_eq!(w.held(X), expected);
    w.assert_replays_write_nothing(m(60) + APPLY_DELAY);
    w.recompute_at(X);
    assert_eq!(w.held(X), expected);
}

/// Returns the INFORM ACK of `mac` for [`X`] at minute `time`, which confirms
/// reports and changes no binding.
fn inform(mac: u8, time: i64) -> Lease {
    Lease {
        msg: DaiDhcpMsg::InformAck,
        ..lease(mac, X, time, 60)
    }
}

/// Has endpoint 1 report [`X`] from minute 10 to 50, confirmed by an INFORM ACK
/// at 0, which confirms none after 60.
fn reports_confirmed_until_an_hour(w: &mut World) {
    w.applied(A, &inform(1, 0));
    w.reports(1, X, 10, 50);
    assert_eq!(w.rows_at(X), [(1, 10, 50, true, None)]);
}

#[test]
fn the_end_of_a_period_that_is_no_longer_confirmed_extends_the_binding() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], -30);
    reports_confirmed_until_an_hour(&mut w);
    w.told(1, X, 10, 74);
    w.apply_at(&[1], 90);
    let rows = [(1, 10, 55, true, None), (1, 74, 74, false, None)];
    assert_eq!(w.rows_at(X), rows);
    assert_eq!(w.held(X), [(10, 134, SELF, device)]);
    w.assert_replays_write_nothing(m(90) + APPLY_DELAY);
    w.recompute_at(X);
    assert_eq!(w.held(X), [(10, 134, SELF, device)]);

    // Back within the hour, the endpoint continues the row of that end.
    w.told(1, X, 95, 110);
    w.apply_at(&[1], 110);
    let rows = [(1, 10, 55, true, None), (1, 74, 110, false, None)];
    assert_eq!(w.rows_at(X), rows);
    assert_eq!(w.held(X), [(10, 170, SELF, device)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), [(10, 170, SELF, device)]);
}

#[test]
fn the_end_of_a_period_that_is_no_longer_confirmed_opens_nothing() {
    // A sensor gives the address to device 2 until minute 60.
    let mut w = office();
    w.joins(1, &[wired(1, X)], -30);
    w.applied(A, &lease(2, X, -5, 7200));
    reports_confirmed_until_an_hour(&mut w);
    let release = Lease {
        msg: DaiDhcpMsg::Release,
        ..lease(2, X, 60, 7200)
    };
    w.applied(A, &release);
    w.told(1, X, 10, 74);
    w.apply_at(&[1], 90);
    let rows = [(1, 10, 55, true, None), (1, 74, 74, false, None)];
    assert_eq!(w.rows_at(X), rows);
    let expected = [(-5, 60, Kind::DhcpLease, w.owner(2))];
    assert_eq!(w.held(X), expected);
    w.recompute_at(X);
    assert_eq!(w.held(X), expected);
}

#[test]
fn the_end_of_a_period_that_became_confirmed_extends_the_binding_of_a_sensor() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], -200);
    w.applied(A, &lease(1, X, -100, 86_400));
    w.reports(1, X, 0, 20);
    assert_eq!(w.rows_at(X), [(1, 0, 20, false, None)]);
    w.applied(A, &inform(1, 25));
    assert_eq!(w.binding(X, m(-100)).last_strong, m(-100));
    w.told(1, X, 0, 32);
    w.apply_at(&[1], 40);
    let rows = [(1, 0, 20, false, None), (1, 32, 32, true, None)];
    assert_eq!(w.rows_at(X), rows);
    assert_eq!(w.binding(X, m(-100)).last_strong, m(32));
    let held = w.held(X);
    assert_eq!(held.len(), 1);
    w.recompute_at(X);
    assert_eq!(w.held(X), held);
    assert_eq!(w.binding(X, m(-100)).last_strong, m(32));
}

#[test]
fn the_end_of_a_period_counts_alike_before_and_after_a_report_of_another_device() {
    // At 78 device 1 reports the address no longer confirmed, as device 2, and at
    // 112 both still report it.
    // A sensor may have seen something that concerns neither of them since.
    let orders = [([1, 2], false), ([2, 1], false), ([2, 1], true)];
    for (confirmed, time) in [(true, 78), (false, 112)] {
        for (order, released) in orders {
            let context = format!("{confirmed} {order:?} {released}");
            let mut w = office();
            let device = w.joins(1, &[wired(1, X)], -30);
            w.joins(2, &[wired(2, X)], -30);
            if confirmed {
                w.applied(A, &inform(1, 0));
            }
            w.reports(1, X, 10, 50);
            w.told(1, X, 10, 62);
            w.told(2, X, time, time + 5);
            w.apply_at(&[order[0]], time);
            if released {
                let release = Lease {
                    msg: DaiDhcpMsg::Release,
                    ..lease(3, X, time + 8, 3600)
                };
                w.applied(A, &release);
            }
            w.apply_at(&[order[1]], time);
            let rows = if confirmed {
                vec![(1, 10, 50, true, None), (1, 62, 62, false, None)]
            } else {
                vec![(1, 10, 62, false, None)]
            };
            let of_first: Vec<_> = w.rows_at(X).into_iter().filter(|r| r.0 == 1).collect();
            assert_eq!(of_first, rows, "{context}");
            let expected = [(10, time, SELF, device)];
            assert_eq!(w.held(X), expected, "{context}");
            w.recompute_at(X);
            assert_eq!(w.held(X), expected, "{context}");
        }
    }
}

#[test]
fn the_end_of_a_period_counts_alike_before_and_after_an_arp_of_another_device() {
    // The binding reaches minute 110 without the end of the period and 122 with
    // it, so that a single O20 at 112 does not switch it.
    for arp_first in [false, true] {
        let mut w = office();
        let device = w.joins(1, &[wired(1, X)], -30);
        w.reports(1, X, 10, 50);
        w.told(1, X, 10, 62);
        if arp_first {
            w.arp(2, X, 112);
        }
        w.apply_at(&[1], 112);
        if !arp_first {
            w.arp(2, X, 112);
        }
        let expected = [(10, 122, SELF, device)];
        assert_eq!(w.held(X), expected, "{arp_first}");
        w.recompute_at(X);
        assert_eq!(w.held(X), expected, "{arp_first}");
    }
}

#[test]
fn an_extension_ends_where_the_next_binding_starts() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 30);
    assert_eq!(w.held(X), [(10, 90, SELF, device)]);
    // Another device has it from minute 92 on, when the binding is over.
    w.told(1, X, 10, 40);
    w.applied(A, &lease(2, X, 92, 3600));
    w.apply_at(&[1], 95);
    let expected = [
        (10, 92, SELF, device),
        (92, 212, Kind::DhcpLease, w.owner(2)),
    ];
    assert_eq!(w.held(X), expected);
    assert_eq!(w.rows_at(X), [(1, 10, 40, false, None)]);
    w.recompute_at(X);
    assert_eq!(w.held(X), expected);
}

#[test]
fn a_late_caller_has_the_times_in_between_applied() {
    // Five hours without a call: one binding, and one row.
    let mut w = office();
    let device = w.server(1, 1, 0);
    w.reports(1, X, 10, 30);
    for time in [90, 150, 210, 270, 310] {
        w.same_nics(1, time);
    }
    w.told(1, X, 10, 330);
    w.apply_at(&[1], 330);
    assert_eq!(w.rows_at(X), [(1, 10, 330, true, None)]);
    assert_eq!(w.held(X), [(10, 390, SELF, device)]);
    w.assert_recomputes(X);

    // What confirmed them is found for each of them.
    drop(w);
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.arp(1, X, 10);
    w.reports(1, X, 10, 30);
    w.same_nics(1, 200);
    w.told(1, X, 10, 200);
    w.apply_at(&[1], 200);
    let rows = w.rows_at(X);
    assert_eq!(rows, [(1, 10, 70, true, None), (1, 85, 200, false, None)]);
    let held = w.held(X);
    assert_eq!(held[0], (10, 130, Kind::ArpPair, device));
    assert_eq!((held.len(), held[1].1, held[1].3), (2, 260, device));

    // Two periods more than an hour apart are two rows, the first of which
    // reaches its end.
    drop(w);
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 30);
    w.told(1, X, 10, 50);
    w.told(1, X, 111, 170);
    w.apply_at(&[1], 170);
    let rows = w.rows_at(X);
    assert_eq!(rows, [(1, 10, 50, false, None), (1, 170, 170, false, None)]);
}

#[test]
fn an_endpoint_that_waited_for_its_device_has_no_earlier_binding() {
    let mut w = office();
    // A device with its MAC that nothing tells more of makes it wait.
    w.leased(lan(1), "10.0.9.9", m(-10_000));
    w.nics(1, &[wired(1, X)], 0);
    w.alive(1, m(0));
    assert_eq!(w.device_of(1), None);
    let day = 24 * 60;
    for time in (60..day).step_by(60) {
        w.same_nics(1, time);
        w.told(1, X, 0, time);
        w.process(&[1], m(time));
    }
    assert_eq!((w.device_of(1), w.rows_at(X)), (None, vec![]));
    w.told(1, X, 0, day);
    w.process(&[1], m(day));
    let device = w.device_of(1).unwrap();
    let first = day - 15;
    assert_eq!(w.rows_at(X), [(1, first, first, false, None)]);
    assert_eq!(w.held(X), [(first, first + 60, SELF, device)]);
}

#[test]
fn processing_again_after_a_restart_changes_nothing() {
    let mut w = office();
    let [default, _] = two_sites(&w);
    network_to(&w, Some(&default));
    w.server(1, 1, 0);
    w.joins(2, &[wired(2, X), wired(2, Y)], 0);
    w.joins(3, &[wired(3, "192.168.0.9")], 0);
    for time in (10..=100).step_by(5) {
        w.told(1, X, 10, time);
        if time <= 40 {
            w.told(2, X, 10, time);
        }
        w.told(2, Y, 10, time);
        // Its site is unknown.
        w.told(3, "192.168.0.9", 10, time);
        if time % 15 == 0 {
            w.arp(2, Y, time);
        }
        w.apply_at(&[1, 2, 3], time);
        w.assert_replays_write_nothing(m(time) + APPLY_DELAY);
    }
}

// ---- The rows ----

#[test]
fn a_row_is_written_after_more_than_fifteen_minutes() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.told(1, X, 10, 10);
    w.apply_at(&[1], 10);
    w.told(1, X, 10, 60);
    let written = w.written();
    for time in [15, 24, 25] {
        w.apply_at(&[1], time);
        assert_eq!(w.written(), written, "{time}");
    }
    w.process(&[1], m(25) + APPLY_DELAY + 1);
    assert!(w.written() > written);
    let key_and_row = w.rows_of(DAI_HOST_EVIDENCE, CUSTOMER);
    let row: HostEvidenceRow = deserialize(&key_and_row[0].1).unwrap();
    assert_eq!((key_and_row.len(), row.last), (1, m(25) + 1));
}

#[test]
fn a_gap_of_more_than_an_hour_starts_a_new_row() {
    for (second, rows) in [(90, 1), (91, 2)] {
        let mut w = office();
        w.joins(1, &[wired(1, X)], 0);
        w.told(1, X, 10, 30);
        w.apply_at(&[1], 30);
        w.told(1, X, second, second + 5);
        w.apply_at(&[1], second + 5);
        assert_eq!(w.rows_at(X).len(), rows, "{second}: {:?}", w.rows_at(X));
        w.assert_replays_write_nothing(m(second + 5) + APPLY_DELAY);
    }
}

#[test]
fn an_address_that_did_not_count_meanwhile_starts_a_new_row() {
    let mut w = office();
    w.joins(1, &[wired(1, X)], 0);
    w.reports(1, X, 10, 30);
    w.nics(1, &[wired(1, Y)], 31);
    w.told(1, X, 10, 35);
    w.apply_at(&[1], 35);
    let written = w.written();
    w.apply_at(&[1], 35);
    assert_eq!(w.written(), written);
    w.nics(1, &[wired(1, X)], 36);
    w.told(1, X, 10, 40);
    w.apply_at(&[1], 40);
    let left_out = Some(RowEnd::LeftOut);
    let rows = w.rows_at(X);
    assert_eq!(
        rows,
        [(1, 10, 30, false, left_out), (1, 40, 40, false, None)]
    );
}

// ---- What confirms a report ----

#[test]
fn evidence_with_a_mac_of_the_endpoint_confirms_its_reports_for_an_hour() {
    let start = |mac, time| session(mac, X, time, DaiAcctStatus::Start);
    let inform = |mac, time| {
        Lease {
            msg: DaiDhcpMsg::InformAck,
            ..lease(mac, X, time, 60)
        }
        .body()
    };
    let release = |mac, time| Lease::release(m(time), X, mac).body();
    let bodies: [&dyn Fn(u8, i64) -> DaiObservationBody; 6] = [
        &|mac, time| lease(mac, X, time, 60).body(),
        &inform,
        &release,
        &|mac, _| arp(mac, X),
        &start,
        &|mac, time| reply(mac, X, time, 60),
    ];
    for (nth, body) in bodies.iter().enumerate() {
        // Its own MAC and another one, on both sides of its time and an hour.
        for (mac, seen, confirmed) in [
            (1, 100, true),
            (1, 40, true),
            (1, 39, false),
            (1, 101, false),
            (2, 100, false),
        ] {
            let mut w = office();
            w.joins(1, &[wired(1, X)], 0);
            w.applied(A, &lease(2, Y, 1, 86_400));
            w.told(1, X, 100, 105);
            if seen <= 100 {
                w.observed(A, &body(mac, seen), m(seen), m(seen));
            }
            w.apply_at(&[1], 100);
            let [(1, 100, 100, found, None)] = w.rows_at(X)[..] else {
                panic!("{:?}", w.rows_at(X));
            };
            assert_eq!(found, confirmed, "{nth} {mac} {seen}");
        }
    }
}

#[test]
fn evidence_at_another_site_or_address_confirms_nothing() {
    let mut w = office();
    let [default, east] = two_sites(&w);
    network_to(&w, Some(&default));
    w.joins(1, &[wired(1, X)], 0);
    w.arp(1, Y, 9);
    w.told(1, X, 10, 10);
    w.apply_at(&[1], 10);
    assert_eq!(sites_of(&w)[0], [(default, 10, 10)]);
    assert!(!w.rows_at(X)[0].3);
    // Of two sites with the MAC none is the one that just saw it.
    w.arp(1, X, 20);
    w.observed(B, &arp(1, X), m(20), m(20));
    network_to(&w, Some(&east));
    w.told(1, X, 10, 25);
    w.apply_at(&[1], 25);
    assert_eq!(sites_of(&w)[0][1], (east, 25, 25));
}

#[test]
fn a_mac_counts_from_an_hour_before_its_table_to_thirty_days_after() {
    // The table with the MAC is of minute 0.
    for (time, confirmed) in [
        (-60, true),
        (-61, false),
        (30 * 24 * 60, true),
        (30 * 24 * 60 + 1, false),
    ] {
        let mut w = office();
        w.interfaces(1, &[(WLAN, wlan(9))], m(-100));
        w.alive(1, m(-100));
        w.nics(1, &[wired(1, X)], 0);
        w.arp(1, X, time);
        w.told(1, X, time, time);
        w.apply_at(&[1], time);
        assert_eq!(w.rows_at(X), [(1, time, time, confirmed, None)]);
    }
}

#[test]
fn a_static_address_of_a_server_is_confirmed() {
    let role = |role: &'static str| (DaiHostOsFamily::Windows, Some(role));
    for ((family, role), nic, confirmed) in [
        (role("server"), fixed(1, X), true),
        (role("member_server"), fixed(1, X), true),
        (role("domain_controller"), fixed(1, X), true),
        (role("member_workstation"), fixed(1, X), false),
        (role("standalone_workstation"), fixed(1, X), false),
        ((DaiHostOsFamily::Windows, None), fixed(1, X), false),
        (role("member_server"), wired(1, X), false),
        (
            role("member_server"),
            Nic {
                dhcp: None,
                ..fixed(1, X)
            },
            false,
        ),
        (
            role("member_server"),
            Nic {
                default_route: None,
                ..fixed(1, X)
            },
            false,
        ),
        ((DaiHostOsFamily::Linux, None), fixed(1, X), true),
        ((DaiHostOsFamily::Linux, None), wired(1, X), false),
        (
            (DaiHostOsFamily::Linux, None),
            Nic {
                dhcp: None,
                ..fixed(1, X)
            },
            false,
        ),
        (
            (DaiHostOsFamily::Linux, None),
            Nic {
                kind: WLAN,
                ..fixed(1, X)
            },
            false,
        ),
    ] {
        let mut w = office();
        if let Some(role) = role {
            w.os_table(1, role, "corp.example", "srv", m(0));
        }
        w.nics(1, &[nic], 0);
        let report = DaiEndpointReport {
            os_family: family,
            ..report_of(1, own_hw(1), m(0))
        };
        w.store.store_dai_endpoint_report(&report).unwrap();
        w.process(&[1], m(0));
        w.told(1, X, 10, 200);
        w.apply_at(&[1], 10);
        assert_eq!(w.rows_at(X), [(1, 10, 10, confirmed, None)], "{role:?}");
        // Not by a table older than 3 hours.
        w.apply_at(&[1], 181);
        let last = *w.rows_at(X).last().unwrap();
        assert_eq!((last.2, last.3), (181, false), "{role:?}");
    }
}

#[test]
fn a_pc_that_takes_an_office_address_home_is_confirmed_for_an_hour() {
    let mut w = office();
    let device = w.joins(1, &[wired(1, X)], 0);
    w.applied(A, &lease(1, X, 10, 86_400));
    w.reports(1, X, 10, 200);
    let rows = w.rows_at(X);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!((rows[0].1, rows[0].3), (10, true));
    assert!((55..=70).contains(&rows[0].2), "{rows:?}");
    assert!(!rows[1].3);
    // The binding ends as if the last one had been its last confirmation.
    let held = w.held(X);
    let end = rows[0].2 + 2 * 24 * 60;
    assert_eq!(held, [(10, end, Kind::DhcpLease, device)]);
    w.assert_recomputes(X);
}
