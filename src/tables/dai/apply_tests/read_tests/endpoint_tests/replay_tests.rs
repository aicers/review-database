//! Tests that a report is processed once: again it writes nothing, except
//! after the endpoint's own VDI state changed.

use super::*;

/// Whether an operator decided a conflict or split its identifier off.
#[derive(Clone, Copy, Debug)]
enum Unblocked {
    Dismissed,
    Split,
}

impl World {
    /// Processes the endpoints of [`CUSTOMER`] again at `now`, as sweeps after
    /// a restart and as repeated calls do, and asserts that nothing is written.
    pub(super) fn assert_replays_write_nothing(&mut self, now: i64) {
        let kept = self.times.clone();
        let rows = self.everything();
        let written = self.written();
        let orders = [[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1]];
        for times in [kept.clone(), DaiEndpointReportTimes::default()] {
            for order in &orders {
                for size in [1, 2, order.len()] {
                    self.times = times.clone();
                    for endpoints in order.chunks(size) {
                        self.process(endpoints, now);
                    }
                    assert_eq!(self.written(), written, "{order:?} by {size} at {now}");
                }
            }
        }
        assert_eq!(self.everything(), rows);
        self.times = kept;
    }
}

#[test]
fn an_endpoint_is_not_linked_by_what_another_one_reports_after_it() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    // Endpoint 1 takes over the hardware endpoint 2 has, in a batch of its own.
    w.report(2, hw(2, Some(2)), m(2));
    w.report(1, hw(3, Some(2)), m(40));
    w.process(&[2], m(41));
    w.process(&[1], m(41));
    assert!(w.ids(device).contains(&smbios(2)));
    assert_eq!(w.device_of(2), None);
    for now in [m(41), m(600)] {
        w.assert_replays_write_nothing(now);
    }
    assert_eq!(w.device_of(2), None);

    // Its next report is of the same hardware, and links it.
    w.reported(2, hw(2, Some(2)), m(80));
    assert_eq!(w.device_of(2), Some(device));
    w.assert_replays_write_nothing(m(81));
}

#[test]
fn an_endpoint_is_not_linked_by_a_device_another_one_gets_after_it() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.reported(1, same.clone(), m(1));
    w.reported(2, same.clone(), m(2));
    w.put_on(1, device, m(3));
    w.assert_replays_write_nothing(m(4));
    assert_eq!(w.device_of(2), None);
    w.reported(2, same, m(40));
    assert_eq!(w.device_of(2), Some(device));
}

#[test]
fn an_endpoint_is_not_linked_when_a_conflict_that_kept_it_off_ends() {
    for state in [Open, Acknowledged] {
        for how in [Unblocked::Dismissed, Unblocked::Split] {
            let mut w = world();
            let same = hw(1, Some(1));
            let device = w.device_of_mac(1);
            w.on_device(1, same.clone(), device);
            w.put_dispute(&smbios(1), &[device], state);
            w.reported(2, same.clone(), m(2));
            assert_eq!(w.device_of(2), None);
            match how {
                Unblocked::Dismissed => w.dismiss(&smbios(1)),
                Unblocked::Split => {
                    split_in(&w.dai(), device, &[smbios(1)]).unwrap();
                    assert_eq!(w.disputes(), BTreeMap::new());
                }
            }
            w.assert_replays_write_nothing(m(3));
            assert_eq!(w.device_of(2), None, "{state:?} {how:?}");
            w.reported(2, same, m(40));
            assert_eq!(w.device_of(2), Some(device), "{state:?} {how:?}");
        }
    }
}

#[test]
fn the_reports_of_clones_change_no_conflict_again() {
    // The report that completes the turns is of either one.
    for turns in [[2, 1, 2].as_slice(), &[2, 1, 2, 1]] {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        w.on_device(1, same.clone(), device);
        for (minute, n) in (5..).zip(turns) {
            w.reported(*n, same.clone(), m(minute));
            w.assert_replays_write_nothing(m(minute));
        }
        let new = w.device_of(2).unwrap();
        assert_ne!(new, device);
        let row = w.dispute(&smbios(1));
        assert_eq!(row.devices, set(&[device, new]));
        // The older of the two reports, which came before the conflict, does
        // not move its first time back.
        w.process(&[1], m(9));
        w.process(&[2], m(9));
        assert_eq!(w.dispute(&smbios(1)), row);
        let feed = w.feed_rows();
        assert_eq!(feed.len(), 1);

        merge_in(&w.dai(), device, &[new]).unwrap();
        assert_eq!(w.disputes(), BTreeMap::new());
        w.assert_replays_write_nothing(m(10));
        assert_eq!(w.disputes(), BTreeMap::new());
        assert_eq!(w.feed_rows(), feed);
        // A newer report shows them alive together still.
        w.reported(1, same, m(11));
        assert_eq!(w.dispute(&smbios(1)).devices, set(&[device]));
    }
}

#[test]
fn a_merge_that_leaves_a_conflict_has_it_unchanged_by_the_reports() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    for n in [2, 3] {
        w.reported(n, same.clone(), m(2));
    }
    w.take_turns(&[1, 2, 3, 1, 2, 3], &same, 3);
    let two = w.device_of(2).unwrap();
    merge_in(&w.dai(), device, &[two]).unwrap();
    let row = w.dispute(&smbios(1));
    assert_eq!(row.devices, set(&[device, w.device_of(3).unwrap()]));
    w.assert_replays_write_nothing(m(9));
    assert_eq!(w.dispute(&smbios(1)), row);
}

#[test]
fn the_endpoints_own_vdi_state_has_its_report_processed_once_more() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    set_vdi_in(&w.dai(), 2, true);
    w.reported(2, same.clone(), m(2));
    assert_eq!(w.device_of(2), None);
    w.assert_replays_write_nothing(m(3));
    set_vdi_in(&w.dai(), 2, false);
    w.process(&[2], m(4));
    assert_eq!(w.device_of(2), Some(device));
    w.assert_replays_write_nothing(m(5));
    // A re-approval with the state it has is none.
    set_vdi_in(&w.dai(), 2, false);
    w.assert_replays_write_nothing(m(5));
    // The other way its hardware goes.
    w.reported(2, hw(2, Some(1)), m(6));
    assert!(w.ids(device).contains(&machine(2)));
    set_vdi_in(&w.dai(), 2, true);
    w.process(&[2], m(7));
    assert_eq!(w.device_of(2), Some(device));
    assert!(!w.ids(device).contains(&machine(2)));
    w.assert_replays_write_nothing(m(8));
}

#[test]
fn the_vdi_state_of_another_endpoint_does_not_link_one() {
    let mut w = world();
    let same = hw(1, Some(1));
    let device = w.device_of_mac(1);
    w.on_device(1, same.clone(), device);
    set_vdi_in(&w.dai(), 1, true);
    w.process(&[1], m(2));
    w.reported(2, same.clone(), m(2));
    assert_eq!(w.device_of(2), None);
    set_vdi_in(&w.dai(), 1, false);
    w.process(&[2], m(3));
    assert_eq!(w.device_of(2), None);
    w.process(&[1], m(3));
    assert!(w.ids(device).contains(&smbios(1)));
    w.assert_replays_write_nothing(m(4));
    assert_eq!(w.device_of(2), None);
    w.reported(2, same, m(40));
    assert_eq!(w.device_of(2), Some(device));
}

#[test]
fn a_changed_vdi_state_links_under_the_usual_conditions_only() {
    type Change = fn(&mut World, Uuid);
    let nothing: Change = |_, _| {};
    let placed: Change = |w, _| w.place(2);
    let open: Change = |w, device| w.put_dispute(&smbios(1), &[device], Open);
    let duplicated: Change = |w, _| {
        w.store.record_dai_duplicate_key(id(2), m(3), m(3)).unwrap();
    };
    let alive: Change = |w, _| w.take_turns(&[1, 2], &hw(1, Some(1)), 3);
    for (name, change, linked) in [
        ("nothing", nothing, true),
        ("placed", placed, false),
        ("conflict", open, false),
        ("duplicated key", duplicated, false),
        ("alive", alive, false),
    ] {
        let mut w = world();
        let device = w.device_of_mac(1);
        w.on_device(1, hw(1, Some(1)), device);
        set_vdi_in(&w.dai(), 2, true);
        w.reported(2, hw(1, Some(1)), m(2));
        change(&mut w, device);
        set_vdi_in(&w.dai(), 2, false);
        w.process(&[2], m(5));
        assert_eq!(w.device_of(2), linked.then_some(device), "{name}");
        w.assert_replays_write_nothing(m(6));
        w.assert_replays_write_nothing(m(5) + 2 * DAY);
    }
}

#[test]
fn a_vdi_state_changed_there_and_back_links_no_clone() {
    for clone in [false, true] {
        let mut w = world();
        let same = hw(1, Some(1));
        let device = w.device_of_mac(1);
        w.on_device(1, same.clone(), device);
        w.put_dispute(&smbios(1), &[device], Open);
        let turns: &[u128] = if clone { &[2, 1, 2] } else { &[2] };
        w.take_turns(turns, &same, 2);
        w.dismiss(&smbios(1));
        for vdi in [true, false] {
            set_vdi_in(&w.dai(), 2, vdi);
        }
        w.times = DaiEndpointReportTimes::default();
        w.process(&[2], m(600));
        assert_eq!(w.device_of(2), (!clone).then_some(device), "{clone}");
        w.assert_replays_write_nothing(m(600));
    }
}

#[test]
fn a_report_from_ahead_of_the_clock_is_processed_once_too() {
    let mut w = world();
    let device = w.device_of_mac(1);
    w.on_device(1, hw(1, Some(1)), device);
    // The key counts as duplicated until minute 10.
    w.store
        .record_dai_duplicate_key(id(1), m(10) - DAY, m(2))
        .unwrap();
    w.report(1, hw(2, Some(2)), m(20));
    w.process(&[1], m(5));
    let ids = w.ids(device);
    assert!(ids.contains(&smbios(1)));
    w.assert_replays_write_nothing(m(15));
    // One from before it, after the clock was set back, is another report.
    w.reported(1, hw(3, Some(3)), m(12));
    assert!(w.ids(device).contains(&smbios(3)));
}

#[test]
fn a_report_stored_while_another_is_processed_is_processed_next() {
    let (mut w, [device, _]) = before_link();
    set_before_commit_hook(Box::new(|db| {
        open_dai(db)
            .store_endpoint_report(&report_of(2, hw(3, Some(1)), m(6)))
            .unwrap();
    }));
    w.process(&[2], m(7));
    assert_eq!(w.device_of(2), Some(device));
    assert!(w.ids(device).contains(&machine(2)));
    w.process(&[2], m(7));
    assert!(!w.ids(device).contains(&machine(2)));
    assert!(w.ids(device).contains(&machine(3)));
    w.assert_replays_write_nothing(m(8));
}

#[test]
fn a_re_approval_racing_the_processing_of_its_endpoint_counts() {
    for vdi in [true, false] {
        let (mut w, [device, _]) = before_link();
        set_vdi_in(&w.dai(), 2, !vdi);
        set_before_commit_hook(Box::new(move |db| set_vdi_in(&open_dai(db), 2, vdi)));
        w.process(&[2], m(6));
        assert_eq!(w.device_of(2), (!vdi).then_some(device), "{vdi}");
        w.assert_replays_write_nothing(m(7));
    }
}
