//! Tests of the merges without an operator: the ten conditions and what follows
//! from each, the queue, the blocked pairs, the duplicate candidates of an
//! endpoint, and the races and the deletion of the three tables.

use std::cell::RefCell;

use review_protocol::types::{DaiAcctStatus, DaiDhcpv6Msg, DaiNeighborClaim};

use super::super::super::super::super::{
    PrefixStep, clear_prefix_hook,
    device::{
        AliasReason, AliasRow, ArpExclusionEnd, EvidenceRow, alias_key, decode_evidence_key,
        evidence_key_prefix,
    },
    device_retention::set_address_read_hook,
    host_mac::{Adapter, host_mac_key},
    operator::set_before_operation_commit_hook,
    set_prefix_hook,
};
use super::super::super::super::ndp_tests::ndp;
use super::*;
use crate::{
    DAI_DEVICE_MAX_TAGS, DAI_MERGE_DEFAULT_MAX_COUNT, DaiChangeKind, DaiCriticality,
    DaiDuplicateCandidateState as State, DaiOperatorClassification, DaiOsFamily, DaiVerdict,
    tables::{DAI_CUSTOMER_SETTINGS, DAI_DEVICE_ALIASES, DAI_EVIDENCE, DAI_SITE_POLICY_GUARD},
};

/// When the endpoint of [`ready`] is processed with its second table.
const T: i64 = NOON + 100 * MINUTE;

/// Changes a world and the devices E, if there is one, and D in it.
type Change = fn(&mut World, Option<Uuid>, Uuid);

/// What follows for a pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Queued,
    Candidate,
    Nothing,
}

/// Returns a world in which endpoint 1 is on the device E of its wireless
/// adapter, if `linked`, and reports the MAC 1 of D, which was leased an address
/// it had, for the first time at [`T`]. Nothing has been processed since.
fn ready(linked: bool) -> (World, Option<Uuid>, Uuid) {
    ready_with(world(), linked, &own_hw(1))
}

/// Returns `w`, a new world, as [`ready`] does, with endpoint 1 reporting
/// `hardware`.
fn ready_with(
    mut w: World,
    linked: bool,
    hardware: &DaiEndpointHardware,
) -> (World, Option<Uuid>, Uuid) {
    let own = linked.then(|| {
        w.interfaces(1, &[(WLAN, wlan(9))], m(1));
        w.reported(1, hardware.clone(), m(1));
        w.device_of(1).unwrap()
    });
    let other = w.leased(lan(1), "10.0.0.1", m(90));
    w.had(1, "10.0.0.1", m(90), m(95));
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1))], T);
    w.report(1, hardware.clone(), T);
    (w, own, other)
}

/// Returns the world of [`ready`] with the pair of E and D queued, after
/// `prepare` changed it.
fn queued(prepare: impl FnOnce(&World, Uuid, Uuid)) -> (World, Uuid, Uuid) {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    prepare(&w, own, other);
    w.process(&[1], T);
    assert_eq!(effect_of(&w, own, other), Effect::Queued);
    (w, own, other)
}

fn effect_of(w: &World, a: Uuid, b: Uuid) -> Effect {
    let pair = set(&[a, b]);
    let candidate = w.candidates().remove(&pair);
    let queued = w.queue().contains_key(&pair);
    match candidate {
        None if queued => Effect::Queued,
        None => Effect::Nothing,
        Some(found) => {
            assert!(!queued);
            let evidence = BTreeSet::from([DaiDuplicateEvidence::SameEndpoint]);
            assert_eq!(found, (State::Open, evidence));
            Effect::Candidate
        }
    }
}

/// Asserts that a merge at `now` takes the queued pair of `own` and `other` off
/// the queue without merging it, and that it has the effect `expected` then.
fn assert_not_merged(
    w: &World,
    (own, other): (Uuid, Uuid),
    expected: Effect,
    now: i64,
    name: &str,
) {
    assert_eq!(effect_of(w, own, other), Effect::Queued, "{name}");
    assert_eq!(w.merge(10, now), (0, 0), "{name}");
    assert_eq!(effect_of(w, own, other), expected, "{name}");
    let devices = w.devices();
    assert!(
        [own, other].iter().all(|d| devices.contains_key(d)),
        "{name}"
    );
    assert_eq!(w.holder(&mac_id(1)), Some(other), "{name}");
    w.assert_consistent();
}

/// Asserts that after `change` the pair of [`ready`] has the effect `expected`,
/// by the processing with and without E and by the merge of the pair queued
/// before.
fn assert_effect(name: &str, change: Change, expected: Effect) {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    change(&mut w, Some(own), other);
    w.process(&[1, 2], T);
    assert_eq!(w.device_of(1), Some(own), "{name}");
    assert_eq!(effect_of(&w, own, other), expected, "{name}");
    assert_eq!(w.holder(&mac_id(1)), Some(other), "{name}");
    // At the same time, as some cases are at the edge of one.
    w.assert_replays_write_nothing(T);
    drop(w);

    // It stops holding while the pair is queued.
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.process(&[1, 2], T);
    assert_eq!(effect_of(&w, own, other), Effect::Queued, "{name}");
    change(&mut w, Some(own), other);
    if expected == Effect::Queued {
        assert_eq!(w.merge(10, T), (1, 0), "{name}");
        w.assert_consistent();
    } else {
        assert_not_merged(&w, (own, other), expected, T, name);
    }
}

/// Asserts the same where the endpoint has no device: it goes to D only if
/// all conditions hold, and else the new device has the effect `expected`.
fn assert_first(name: &str, change: Change, expected: Effect) {
    let (mut w, _, other) = ready(false);
    change(&mut w, None, other);
    w.process(&[1, 2], T);
    let device = w.device_of(1).unwrap();
    assert_eq!(device == other, expected == Effect::Queued, "{name}");
    if device != other {
        assert_eq!(effect_of(&w, device, other), expected, "{name}");
    }
    w.assert_consistent();
    w.assert_replays_write_nothing(T);
}

// ---- The conditions ----

#[test]
fn a_pair_that_meets_all_conditions_is_merged() {
    let nothing: Change = |_, _, _| {};
    assert_effect("nothing", nothing, Effect::Queued);
    assert_first("nothing", nothing, Effect::Queued);

    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.process(&[1], T);
    let queued = w.queue().remove(&set(&[own, other])).unwrap();
    let expected = QueueRow {
        queued_at: T,
        endpoint: id(1),
        mac: mac_id(1).value,
    };
    assert_eq!(queued, expected);
    w.clear_feed();
    assert_eq!(w.merge(DAI_MERGE_DEFAULT_MAX_COUNT, T + 1), (1, 0));
    // The one created first survives, with both MACs.
    assert_eq!(w.devices().into_keys().collect::<Vec<_>>(), [own]);
    assert!(
        w.ids(own)
            .is_superset(&BTreeSet::from([mac_id(1), wlan_id(9)]))
    );
    assert_eq!(w.binding("10.0.0.1", m(90)).device, own);
    assert!(!w.placed(1));
    assert_eq!(w.feed_rows(), []);
    // The history of both tells why.
    let merged: Vec<_> = w
        .history(own)
        .into_iter()
        .filter(|change| change.kind == DaiChangeKind::Merged)
        .collect();
    assert_eq!(
        merged.iter().map(|c| c.device).collect::<BTreeSet<_>>(),
        set(&[own, other])
    );
    for change in &merged {
        assert_eq!(change.source, DaiChangeSource::Automatic);
        assert_eq!(change.time, T + 1);
        assert_eq!(change.reason, Some(reason_of(1, &mac_id(1))));
    }
    assert_eq!(
        w.history(own).iter().filter(|c| c.reason.is_some()).count(),
        2
    );
    w.assert_replays_write_nothing(T + MINUTE);
}

#[test]
fn a_mac_another_endpoint_reported_lately_tells_nothing() {
    let another: Change = |w, _, _| w.interfaces(2, &[(LAN, lan(1))], T - 30 * DAY);
    assert_effect("30 days", another, Effect::Nothing);
    assert_first("30 days", another, Effect::Nothing);
    let long_ago: Change = |w, _, _| w.interfaces(2, &[(LAN, lan(1))], T - 30 * DAY - 1);
    assert_effect("longer ago", long_ago, Effect::Queued);
    // One of E does not count.
    let own: Change = |w, own, _| {
        w.report(2, own_hw(2), m(50));
        w.put_on(2, own.unwrap(), m(50));
        w.interfaces(2, &[(LAN, lan(1))], m(50));
    };
    assert_effect("of E", own, Effect::Queued);
    // Nor one that reported last before this one did first.
    let before: Change = |w, _, _| {
        w.interfaces(2, &[(LAN, lan(1))], m(0));
        w.report(2, own_hw(2), m(0));
    };
    assert_effect("before a reinstallation", before, Effect::Queued);
    assert_first("before a reinstallation", before, Effect::Queued);
    let since: Change = |w, _, _| {
        w.interfaces(2, &[(LAN, lan(1))], m(0));
        w.report(2, own_hw(2), T);
    };
    assert_effect("alive since", since, Effect::Nothing);
    assert_first("alive since", since, Effect::Nothing);
}

#[test]
fn only_the_macs_no_other_endpoint_reported_count() {
    // D has two MACs of the endpoint, of which another one uses the first. That
    // one contradicts, and does not matter.
    let two: Change = |w, _, other| {
        let more = w.leased(wlan(5), "10.0.0.5", m(91));
        merge_in(&w.dai(), other, &[more]).unwrap();
        w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1)), (WLAN, wlan(5))], T);
        w.had(1, "10.0.0.5", m(91), m(95));
        w.interfaces(2, &[(LAN, lan(1))], T);
        w.applied(B, &long_ack(m(93), "10.0.0.6", 1));
    };
    assert_effect("two", two, Effect::Queued);
    let (mut w, own, other) = ready(true);
    two(&mut w, own, other);
    w.process(&[1], T);
    assert_eq!(
        w.queue().into_values().next().unwrap().mac,
        wlan_id(5).value
    );
}

#[test]
fn a_device_with_an_endpoint_is_not_merged() {
    let change: Change = |w, _, other| {
        w.report(2, own_hw(2), m(50));
        w.put_on(2, other, m(50));
    };
    assert_effect("endpoint", change, Effect::Candidate);
    assert_first("endpoint", change, Effect::Candidate);
}

#[test]
fn a_device_with_a_mac_the_endpoint_never_reported_is_not_merged() {
    let change: Change = |w, _, other| w.give(other, &mac_id(7));
    assert_effect("another MAC", change, Effect::Candidate);
    assert_first("another MAC", change, Effect::Candidate);
    // One it reported once is no such.
    let once: Change = |w, _, other| {
        w.give(other, &mac_id(7));
        let row = HostMacRow {
            first: m(0) - 60 * DAY,
            last: m(0) - 60 * DAY,
            adapter: Adapter::Ethernet,
        };
        w.put(
            DAI_HOST_MACS,
            &host_mac_key(CUSTOMER, &mac_id(7).value, id(1)),
            &row,
        );
    };
    assert_effect("a MAC of long ago", once, Effect::Queued);
}

#[test]
fn different_identifiers_of_the_same_kind_prevent_a_merge() {
    // The hardware of endpoint 1 is on E already.
    for (name, change) in [
        ("machine id", (|w, _, d| w.give(d, &machine(55))) as Change),
        ("SMBIOS", |w, _, d| w.give(d, &smbios(55))),
        ("machine account", |w, e, d| {
            w.give(e.unwrap(), &account_id("ONE$@CORP.EXAMPLE"));
            w.give(d, &account_id("TWO$@CORP.EXAMPLE"));
        }),
        ("asset id", |w, e, d| {
            w.edit(e.unwrap(), |edit| edit.set_asset_id(Some("one")));
            w.edit(d, |edit| edit.set_asset_id(Some("two")));
        }),
    ] {
        assert_effect(name, change, Effect::Candidate);
    }
    for (name, change) in [
        ("machine id", (|w, _, d| w.give(d, &machine(55))) as Change),
        ("machine account", |w, _, d| {
            w.give(d, &account_id("TWO$@CORP.EXAMPLE"));
        }),
        ("asset id", |w, _, d| {
            w.edit(d, |edit| edit.set_asset_id(Some("two")));
        }),
    ] {
        assert_first(name, change, Effect::Queued);
    }
    // On one side only.
    for (name, change) in [
        (
            "account of E",
            (|w, e, _| w.give(e.unwrap(), &account_id("ONE$@CORP.EXAMPLE"))) as Change,
        ),
        ("account of D", |w, _, d| {
            w.give(d, &account_id("TWO$@CORP.EXAMPLE"));
        }),
        ("asset id of E", |w, e, _| {
            w.edit(e.unwrap(), |edit| edit.set_asset_id(Some("one")));
        }),
        ("asset id of D", |w, _, d| {
            w.edit(d, |edit| edit.set_asset_id(Some("two")));
        }),
        ("the same asset id", |w, e, d| {
            for device in [e.unwrap(), d] {
                w.edit(device, |edit| edit.set_asset_id(Some("one")));
            }
        }),
    ] {
        assert_effect(name, change, Effect::Queued);
    }
}

#[test]
fn hardware_that_the_device_of_the_endpoint_lacks_allows_a_merge() {
    // An endpoint always reports a machine id, but not always an SMBIOS UUID, and
    // brings them to its device only if it is known to be no VDI.
    for (name, vdi, hardware, of_d) in [
        ("machine id", true, own_hw(1), machine(55)),
        ("SMBIOS", false, hw(101, None), smbios(55)),
        ("SMBIOS of a VDI", true, own_hw(1), smbios(55)),
    ] {
        for on_d in [true, false] {
            let w = world();
            set_vdi_in(&w.dai(), 1, vdi);
            let (mut w, own, other) = ready_with(w, true, &hardware);
            let own = own.unwrap();
            if on_d {
                w.give(other, &of_d);
            }
            w.process(&[1], T);
            assert_eq!(w.device_of(1), Some(own), "{name} {on_d}");
            assert_eq!(effect_of(&w, own, other), Effect::Queued, "{name} {on_d}");
            let of_kind = |device| -> Vec<Identifier> {
                w.ids(device)
                    .into_iter()
                    .filter(|id| id.kind == of_d.kind)
                    .collect()
            };
            let expected: Vec<_> = on_d.then(|| of_d.clone()).into_iter().collect();
            assert_eq!(of_kind(own), [], "{name} {on_d}");
            assert_eq!(of_kind(other), expected, "{name} {on_d}");

            assert_eq!(w.merge(1, T), (1, 0), "{name} {on_d}");
            assert_eq!(w.devices().into_keys().collect::<Vec<_>>(), [own]);
            assert_eq!(of_kind(own), expected, "{name} {on_d}");
            assert_eq!(w.disputes(), BTreeMap::new());
            w.assert_consistent();
        }
    }
}

#[test]
fn a_conflict_that_is_not_dismissed_prevents_a_merge() {
    for (state, expected) in [
        (Open, Effect::Candidate),
        (Acknowledged, Effect::Candidate),
        (Dismissed, Effect::Queued),
    ] {
        let of_d: Change = match state {
            Open => |w, _, d| w.put_dispute(&account_id("X"), &[d, id(77)], Open),
            Acknowledged => |w, _, d| w.put_dispute(&account_id("X"), &[d, id(77)], Acknowledged),
            Dismissed => |w, _, d| w.put_dispute(&account_id("X"), &[d, id(77)], Dismissed),
        };
        assert_effect("of D", of_d, expected);
        assert_first("of D", of_d, expected);
    }
    let of_e: Change = |w, e, _| w.put_dispute(&account_id("X"), &[e.unwrap(), id(77)], Open);
    assert_effect("of E", of_e, Effect::Candidate);
    let of_others: Change = |w, _, _| w.put_dispute(&account_id("X"), &[id(78), id(77)], Open);
    assert_effect("of others", of_others, Effect::Queued);
}

/// Sets a value of an operator to one of two.
type Set = fn(&mut DeviceEdit, bool);

/// Each value an operator sets of which two devices of one machine have the same
/// one, if both have any.
const OPERATOR_VALUES: [(&str, Set); 11] = [
    ("owner", |e, a| e.set_owner(Some(if a { "a" } else { "b" }))),
    ("criticality", |e, a| {
        let low = if a {
            DaiCriticality::Low
        } else {
            DaiCriticality::Critical
        };
        e.set_criticality(Some(low)).unwrap();
    }),
    ("memo", |e, a| e.set_memo(if a { "a" } else { "b" })),
    ("name", |e, a| {
        e.set_operator_name(Some(if a { "a" } else { "b" }), 0);
    }),
    ("type", |e, a| {
        let given = if a {
            DaiDeviceType::Server
        } else {
            DaiDeviceType::Workstation
        };
        e.set_operator_classification(typed(given)).unwrap();
    }),
    ("OS family", |e, a| {
        e.set_operator_classification(DaiOperatorClassification {
            os_family: Some(if a {
                DaiOsFamily::Linux
            } else {
                DaiOsFamily::Windows
            }),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
    ("OS name", |e, a| {
        e.set_operator_classification(DaiOperatorClassification {
            os_name: Some(if a { "a" } else { "b" }.to_string()),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
    ("OS version", |e, a| {
        e.set_operator_classification(DaiOperatorClassification {
            os_version: Some(if a { "a" } else { "b" }.to_string()),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
    ("vendor", |e, a| {
        e.set_operator_classification(DaiOperatorClassification {
            vendor: Some(if a { "a" } else { "b" }.to_string()),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
    ("added roles", |e, a| {
        let role = if a {
            crate::DaiDeviceRole::DnsServer
        } else {
            crate::DaiDeviceRole::DhcpServer
        };
        e.set_operator_classification(DaiOperatorClassification {
            add_roles: BTreeSet::from([role]),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
    ("removed roles", |e, a| {
        let role = if a {
            crate::DaiDeviceRole::DnsServer
        } else {
            crate::DaiDeviceRole::DhcpServer
        };
        e.set_operator_classification(DaiOperatorClassification {
            remove_roles: BTreeSet::from([role]),
            ..DaiOperatorClassification::default()
        })
        .unwrap();
    }),
];

#[test]
fn different_values_of_the_operator_prevent_a_merge() {
    for (name, change) in OPERATOR_VALUES {
        for (of_e, of_d, expected) in [
            (Some(true), None, Effect::Queued),
            (None, Some(true), Effect::Queued),
            (Some(true), Some(true), Effect::Queued),
            (Some(true), Some(false), Effect::Candidate),
        ] {
            let (mut w, own, other) = ready(true);
            let own = own.unwrap();
            for (device, value) in [(own, of_e), (other, of_d)] {
                if let Some(value) = value {
                    w.edit(device, |edit| change(edit, value));
                }
            }
            w.process(&[1], T);
            assert_eq!(
                effect_of(&w, own, other),
                expected,
                "{name} {of_e:?} {of_d:?}"
            );
            let merged = usize::from(expected == Effect::Queued);
            assert_eq!(w.merge(1, T), (merged, 0), "{name}");
        }
    }
}

#[test]
fn values_of_the_operator_that_differ_once_queued_prevent_a_merge() {
    for (name, change) in OPERATOR_VALUES {
        // What E and D have when they are queued, and which one is changed then.
        for (of_e, of_d, change_e) in [
            (Some(true), None, false),
            (None, Some(true), true),
            (Some(true), Some(true), false),
        ] {
            let (w, own, other) = queued(|w, own, other| {
                for (device, value) in [(own, of_e), (other, of_d)] {
                    if let Some(value) = value {
                        w.edit(device, |edit| change(edit, value));
                    }
                }
            });
            let changed = if change_e { own } else { other };
            w.edit(changed, |edit| change(edit, false));
            let name = format!("{name} {of_e:?} {of_d:?}");
            assert_not_merged(&w, (own, other), Effect::Candidate, T, &name);
        }
    }
}

/// Returns `count` tags, those from the one numbered `from` on.
fn tags(from: usize, count: usize) -> Vec<String> {
    (from..from + count).map(|n| format!("t{n:02}")).collect()
}

#[test]
fn a_device_gets_at_most_twenty_tags_by_a_merge() {
    for (shared, expected) in [(1, Effect::Queued), (0, Effect::Candidate)] {
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        // 11 and 10 tags, of which one or none is on both.
        assert_eq!(DAI_DEVICE_MAX_TAGS, 20);
        w.edit(own, |edit| edit.set_tags(tags(0, 11)).unwrap());
        w.edit(other, |edit| edit.set_tags(tags(11 - shared, 10)).unwrap());
        w.process(&[1], T);
        assert_eq!(effect_of(&w, own, other), expected);
        if shared == 1 {
            assert_eq!(w.merge(1, T), (1, 0));
            assert_eq!(w.device(own).tags.len(), 20);
        }
    }

    // The 21st is added while the pair is queued.
    let (w, own, other) = queued(|w, own, other| {
        w.edit(own, |edit| edit.set_tags(tags(0, 11)).unwrap());
        w.edit(other, |edit| edit.set_tags(tags(10, 10)).unwrap());
    });
    w.edit(other, |edit| edit.set_tags(tags(10, 11)).unwrap());
    assert_not_merged(&w, (own, other), Effect::Candidate, T, "21 tags");
}

#[test]
fn what_an_operator_decided_is_left_alone() {
    let blocked: Change = |w, own, other| {
        let pair = DevicePair::new(own.unwrap(), other).unwrap();
        w.put(DAI_MERGE_BLOCKS, &pair.key(CUSTOMER), &());
    };
    assert_effect("blocked", blocked, Effect::Nothing);
    let placed: Change = |w, _, _| w.place(1);
    assert_effect("placed", placed, Effect::Nothing);
    assert_first("placed", placed, Effect::Nothing);

    // A dismissed candidate stays dismissed.
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.give(other, &mac_id(7));
    w.process(&[1], T);
    assert_eq!(effect_of(&w, own, other), Effect::Candidate);
    w.store
        .dismiss_dai_duplicate_candidate(CUSTOMER, own, other, T)
        .unwrap();
    w.interfaces(
        1,
        &[(WLAN, wlan(9)), (LAN, lan(1)), (LAN, lan(7))],
        T + HOUR,
    );
    let dismissed = w.candidates();
    w.process(&[1], T + HOUR);
    w.store
        .find_dai_duplicate_candidates(CUSTOMER, T + HOUR)
        .unwrap();
    assert_eq!((w.candidates(), w.queue()), (dismissed, BTreeMap::new()));
}

#[test]
fn only_a_computer_is_merged() {
    for (device_type, expected) in [
        (DaiDeviceType::Workstation, Effect::Queued),
        (DaiDeviceType::Server, Effect::Queued),
        (DaiDeviceType::Mobile, Effect::Candidate),
        (DaiDeviceType::Printer, Effect::Candidate),
        (DaiDeviceType::Network, Effect::Candidate),
    ] {
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        w.edit(other, |edit| {
            edit.set_operator_classification(typed(device_type))
                .unwrap();
        });
        w.process(&[1], T);
        assert_eq!(effect_of(&w, own, other), expected, "{device_type:?}");
    }
    let printer: Change = |w, _, other| {
        w.edit(other, |edit| {
            edit.set_operator_classification(typed(DaiDeviceType::Printer))
                .unwrap();
        });
    };
    assert_effect("printer", printer, Effect::Candidate);
    assert_first("printer", printer, Effect::Candidate);
}

/// Records `count` merges because of endpoint `n` at `time`.
fn merged_before(w: &World, n: u128, count: usize, time: i64) {
    let dai = w.dai();
    dai.write(|txn| {
        for _ in 0..count {
            dai.record_automatic_merge(txn, CUSTOMER, id(n), time, i64::MIN)?;
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn four_merges_in_thirty_days_are_the_most() {
    let three: Change = |w, _, _| merged_before(w, 1, 3, T - DAY);
    assert_effect("three", three, Effect::Queued);
    let four: Change = |w, _, _| merged_before(w, 1, 4, T - 30 * DAY);
    assert_effect("four", four, Effect::Candidate);
    assert_first("four", four, Effect::Candidate);
    let old: Change = |w, _, _| merged_before(w, 1, 4, T - 30 * DAY - 1);
    assert_effect("four of long ago", old, Effect::Queued);
    // Those of all endpoints of E count together.
    let of_both: Change = |w, own, _| {
        w.report(2, own_hw(2), m(50));
        w.put_on(2, own.unwrap(), m(50));
        merged_before(w, 1, 2, T - DAY);
        merged_before(w, 2, 2, T - DAY);
    };
    assert_effect("of two endpoints", of_both, Effect::Candidate);

    // The merges count themselves: the fifth of a day is not done.
    let mut w = world();
    let adapters: Vec<_> = (1..=6).map(|n| (LAN, lan(n))).collect();
    let addrs = [
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6",
    ];
    for (n, addr) in (1..).zip(addrs) {
        w.leased(lan(n), addr, m(i64::from(n)));
        w.had(1, addr, m(0), m(10));
    }
    w.interfaces(1, &adapters, m(10));
    w.alive(1, m(10));
    assert_eq!(w.queue().len(), 5);
    assert_eq!(w.merge(10, m(11)), (4, 0));
    let own = w.device_of(1).unwrap();
    assert_eq!(w.holder(&mac_id(1)), Some(own));
    assert_eq!(w.devices().len(), 2);
    assert_eq!(w.candidates().len(), 1);
}

#[test]
fn nothing_follows_for_a_device_that_is_ignored_or_hidden() {
    let ignored_d: Change = |w, _, d| w.edit(d, |edit| edit.set_verdict(Verdict::Ignored));
    let hidden_d: Change = |w, _, d| w.edit(d, |edit| edit.set_activity(Activity::Hidden));
    let ignored_e: Change = |w, e, _| {
        w.edit(e.unwrap(), |edit| edit.set_verdict(Verdict::Ignored));
    };
    let hidden_e: Change = |w, e, _| {
        w.edit(e.unwrap(), |edit| edit.set_activity(Activity::Hidden));
    };
    for change in [ignored_d, hidden_d, ignored_e, hidden_e] {
        assert_effect("set aside", change, Effect::Nothing);
    }
    // Also if another condition fails.
    let unfit: Change = |w, _, d| {
        w.give(d, &mac_id(7));
        w.edit(d, |edit| edit.set_verdict(Verdict::Ignored));
    };
    assert_effect("unfit", unfit, Effect::Nothing);
    assert_first("unfit", unfit, Effect::Nothing);
}

// ---- The evidence ----

/// Returns the effect on the pair of E and the device of MAC 1 of what `see`
/// has the sensors see and endpoint 1 report, at [`T`].
fn seen(see: impl Fn(&World)) -> Effect {
    seen_at(T, see)
}

/// Returns the same at `now`.
fn seen_at(now: i64, see: impl Fn(&World)) -> Effect {
    let mut w = world();
    w.interfaces(1, &[(WLAN, wlan(9))], m(1) - 20 * DAY);
    w.alive(1, m(1) - 20 * DAY);
    let own = w.device_of(1).unwrap();
    see(&w);
    let other = w.holder(&mac_id(1)).unwrap();
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1))], now);
    w.report(1, own_hw(1), now);
    w.process(&[1], now);
    w.assert_replays_write_nothing(now);
    effect_of(&w, own, other)
}

fn arp(addr: &str) -> DaiObservationBody {
    DaiObservationBody::ArpPair {
        mac: lan(1),
        ip: ip(addr),
        vlan: None,
        gratuitous: false,
    }
}

#[test]
fn evidence_of_each_kind_that_carries_the_mac_counts() {
    let inform = Lease::new(DaiDhcpMsg::InformAck, m(50), "10.0.0.5", 1).body();
    let radius = DaiObservationBody::RadiusSession {
        time: m(50),
        status: DaiAcctStatus::Start,
        session_id: "session".into(),
        user: "alice@example.test".into(),
        calling_station_id: "02:00:00:00:00:01".into(),
        calling_mac: Some(lan(1)),
        called_station_id: String::new(),
        framed_ip: Some(ip("10.0.0.5")),
        nas_ip: ip("10.0.0.240"),
        nas_id: String::new(),
        nas_port: 1,
        nas_port_id: "port".into(),
        nas_port_type: 15,
        server_ip: ip("10.0.0.241"),
    };
    let lease = Lease::ack(m(50), "10.0.0.5", 1).body();
    let dhcpv6 = DaiObservationBody::Dhcpv6Lease {
        time: m(50),
        msg: DaiDhcpv6Msg::Reply,
        ip: ip("10.0.0.5"),
        prefix_len: None,
        duid: vec![1, 2, 3],
        duid_type: 1,
        duid_mac: Some(lan(1)),
        iaid: 1,
        server_ip: ip("10.0.0.254"),
        server_duid: Vec::new(),
        link_addr: None,
        valid_lifetime: 600,
        preferred_lifetime: 300,
    };
    let neighbor = |claim| ndp(1, "10.0.0.5", claim);
    for (name, body, counts) in [
        ("lease", lease, true),
        ("inform", inform, true),
        ("radius", radius, true),
        ("dhcpv6", dhcpv6, true),
        ("arp", arp("10.0.0.5"), true),
        ("claimed", neighbor(DaiNeighborClaim::Claimed), true),
        ("confirmed", neighbor(DaiNeighborClaim::Confirmed), true),
        ("tentative", neighbor(DaiNeighborClaim::Tentative), true),
        ("dns", dns("pc", "10.0.0.5"), false),
    ] {
        let effect = seen(|w| {
            // The device is known from long ago.
            w.leased(lan(1), "10.0.0.9", m(0) - 10 * DAY);
            w.observed(A, &body, m(50), m(50));
            w.had(1, "10.0.0.5", m(50), m(55));
        });
        let expected = if counts {
            Effect::Queued
        } else {
            Effect::Nothing
        };
        assert_eq!(effect, expected, "{name}");
    }
}

#[test]
fn a_match_has_a_margin_of_ten_minutes() {
    let margin = 10 * MINUTE;
    for (first, last, expected) in [
        (m(50) + margin, m(80), Effect::Queued),
        (m(50) + margin + 1, m(80), Effect::Nothing),
        (m(20), m(50) - margin, Effect::Queued),
        (m(20), m(50) - margin - 1, Effect::Nothing),
    ] {
        let effect = seen(|w| {
            w.leased(lan(1), "10.0.0.1", m(50));
            w.had(1, "10.0.0.1", first, last);
        });
        assert_eq!(effect, expected, "{first} {last}");
    }
}

#[test]
fn evidence_counts_for_seven_days() {
    for (time, expected) in [
        (T - 7 * DAY, Effect::Queued),
        (T - 7 * DAY - 1, Effect::Nothing),
    ] {
        let effect = seen(|w| {
            w.leased(lan(1), "10.0.0.1", time);
            w.had(1, "10.0.0.1", time, time);
        });
        assert_eq!(effect, expected);
        // Nor does a contradiction from before.
        let effect = seen(|w| {
            w.leased(lan(1), "10.0.0.1", time);
            w.had(1, "192.168.0.7", time, time);
        });
        let contradicted = expected == Effect::Queued;
        assert_eq!(effect == Effect::Candidate, contradicted);
    }
}

#[test]
fn evidence_seen_across_the_seven_day_bound_counts_from_its_first_sighting() {
    // Seen for 4 minutes, the last time exactly 7 days before.
    let first = T - 7 * DAY;
    let last = first + 4 * MINUTE;
    for (reported, expected) in [
        (first - 10 * MINUTE, Effect::Queued),
        (first - 10 * MINUTE - 1, Effect::Nothing),
    ] {
        let effect = seen_at(last + 7 * DAY, |w| {
            // The device is known from long ago.
            w.leased(lan(1), "10.0.0.9", m(0) - 10 * DAY);
            w.observed(A, &arp("10.0.0.5"), first, last);
            w.had(1, "10.0.0.5", reported, reported);
        });
        assert_eq!(effect, expected);
    }
}

#[test]
fn the_end_of_an_arp_exclusion_is_no_evidence() {
    for (ended, expected) in [(false, Effect::Queued), (true, Effect::Nothing)] {
        let effect = seen(|w| {
            // The device is known from long ago.
            w.leased(lan(1), "10.0.0.9", m(0) - 10 * DAY);
            w.observed(A, &arp("10.0.0.5"), m(50), m(50));
            w.had(1, "10.0.0.5", m(50), m(55));
            if ended {
                let (key, value) = w.rows_of(DAI_EVIDENCE, CUSTOMER).remove(0);
                let end = EvidenceRow {
                    arp: None,
                    exclusion_end: Some(ArpExclusionEnd {
                        mac: mac_id(1).value,
                        crossing: Vec::new(),
                    }),
                    ..deserialize(&value).unwrap()
                };
                assert_eq!(end.body, arp("10.0.0.5"));
                w.put(DAI_EVIDENCE, &key, &end);
            }
        });
        assert_eq!(effect, expected, "{ended}");
    }
}

#[test]
fn no_evidence_last_seen_before_the_seven_days_is_read() {
    // A value that cannot be read fails whatever reads it.
    for (last_seen, read) in [(T - 7 * DAY, true), (T - 7 * DAY - 1, false)] {
        let (w, ..) = ready(true);
        let (key, _) = w.rows_of(DAI_EVIDENCE, CUSTOMER).pop().unwrap();
        let site = decode_evidence_key(&key).unwrap().site;
        let mut key = evidence_key_prefix(CUSTOMER, &site, ip("10.0.0.1"), last_seen);
        key.push(kind_number(DaiObservationKind::ArpPair));
        key.extend([0; 16]);
        let db = w.db();
        db.put_cf(db.cf_handle(DAI_EVIDENCE).unwrap(), key, b"")
            .unwrap();
        let mut times = DaiEndpointReportTimes::default();
        let done = w.dai().process_endpoints(CUSTOMER, &[id(1)], &mut times, T);
        assert_eq!(done.is_err(), read);
    }
}

#[test]
fn a_contradiction_outweighs_a_match() {
    // At home the endpoint reports an address while the MAC is in the office.
    let office: fn(&World) = |w| {
        w.leased(lan(1), "10.0.0.1", m(50));
        w.had(1, "192.168.0.7", m(40), m(60));
    };
    assert_eq!(seen(office), Effect::Candidate);
    let both = |w: &World| {
        office(w);
        w.applied(B, &long_ack(m(80), "10.0.0.1", 1));
        w.had(1, "10.0.0.1", m(80), m(85));
    };
    assert_eq!(seen(both), Effect::Candidate);
    // Its period is not widened: just after it nothing is contradicted.
    let after = |w: &World| {
        w.leased(lan(1), "10.0.0.1", m(50));
        w.had(1, "192.168.0.7", m(40), m(50) - 1);
    };
    assert_eq!(seen(after), Effect::Nothing);
    // Nor by an address reported at the time, nor when nothing was reported.
    let two_addresses = |w: &World| {
        office(w);
        w.had(1, "10.0.0.1", m(45), m(55));
    };
    assert_eq!(seen(two_addresses), Effect::Queued);
    let silent = |w: &World| {
        w.leased(lan(1), "10.0.0.1", m(50));
    };
    assert_eq!(seen(silent), Effect::Nothing);
}

#[test]
fn a_contradiction_seen_once_queued_prevents_a_merge() {
    // The MAC is seen at the address of the binding again, more than 10 minutes
    // after the endpoint reported that, which has another one until `until`.
    let time = m(110);
    for (until, contradicted) in [(None, false), (Some(time - 1), false), (Some(time), true)] {
        let (w, own, other) = queued(|_, _, _| {});
        w.observed(A, &arp("10.0.0.1"), time, time);
        if let Some(until) = until {
            w.had(1, "192.168.0.7", m(106), until);
        }
        if contradicted {
            assert_not_merged(&w, (own, other), Effect::Candidate, m(120), "contradicted");
        } else {
            // The match from before the pair was queued still counts, and the
            // open binding is not compared.
            assert_eq!(w.merge(1, m(120)), (1, 0), "{until:?}");
        }
    }
}

#[test]
fn a_queued_pair_whose_match_is_too_old_is_not_merged() {
    // The match is of minute 90.
    let last = m(90) + 7 * DAY;
    let (w, ..) = queued(|_, _, _| {});
    assert_eq!(w.merge(1, last), (1, 0));
    drop(w);
    let (w, own, other) = queued(|_, _, _| {});
    assert_not_merged(&w, (own, other), Effect::Nothing, last + 1, "too old");
}

#[test]
fn a_queued_pair_whose_match_is_from_before_a_duplicated_key_is_not_merged() {
    for seen_since in [true, false] {
        let (w, own, other) = queued(|_, _, _| {});
        // The mark ends at minute 110, and the interface table is confirmed
        // after that.
        w.store
            .record_dai_duplicate_key(id(1), m(110) - DAY, T)
            .unwrap();
        w.confirmed(1, DaiHostTable::Interface, m(180));
        if seen_since {
            w.observed(A, &arp("10.0.0.1"), m(120), m(120));
            w.had(1, "10.0.0.1", m(120), m(125));
            assert_eq!(w.merge(1, m(181)), (1, 0));
        } else {
            assert_not_merged(&w, (own, other), Effect::Nothing, m(181), "duplicated");
        }
    }
}

#[test]
fn an_unplugged_adapter_whose_binding_is_open_contradicts_nothing() {
    let effect = seen(|w| {
        w.leased(lan(1), "10.0.0.1", m(50));
        w.had(1, "10.0.0.1", m(48), m(60));
        // The wireless adapter alone from then on; the lease lasts a day.
        w.had(1, "10.0.0.2", m(61), T);
    });
    assert_eq!(effect, Effect::Queued);
}

#[test]
fn evidence_from_before_the_end_of_a_duplicated_key_is_left_out() {
    for (time, expected) in [(m(50), Effect::Queued), (m(50) - 1, Effect::Nothing)] {
        let effect = seen(|w| {
            w.leased(lan(1), "10.0.0.1", time);
            w.had(1, "10.0.0.1", time, m(55));
            w.store
                .record_dai_duplicate_key(id(1), m(50) - DAY, m(49))
                .unwrap();
        });
        assert_eq!(effect, expected);
    }
}

#[test]
fn a_pc_that_reports_the_mac_of_a_printer_does_not_absorb_it() {
    for linked in [true, false] {
        let mut w = world();
        let printer = w.leased(lan(1), "10.0.0.1", m(0));
        if linked {
            w.interfaces(1, &[(WLAN, wlan(9))], m(1));
            w.alive(1, m(1));
        }
        w.had(1, "10.0.0.2", m(0), T);
        for (sensor, time) in [(A, m(20)), (A, m(40)), (B, m(60))] {
            w.observed(sensor, &arp("10.0.0.1"), time, time + MINUTE);
        }
        w.interfaces(1, &[(LAN, lan(1)), (WLAN, wlan(9))], m(70));
        w.alive(1, m(70));
        let own = w.device_of(1).unwrap();
        assert_ne!(own, printer);
        for hour in 1..30 {
            w.confirmed(1, DaiHostTable::Interface, m(70 + 61 * hour));
            w.process(&[1], m(70 + 61 * hour));
            assert_eq!(w.merge(10, m(70 + 61 * hour)), (0, 0));
        }
        assert_eq!(effect_of(&w, own, printer), Effect::Candidate);
        assert_eq!(w.holder(&mac_id(1)), Some(printer));
    }
}

// ---- The results ----

#[test]
fn each_result_treats_a_pair_by_the_candidate_it_is() {
    let same_name = DaiDuplicateEvidence::SameName;
    let same_endpoint = DaiDuplicateEvidence::SameEndpoint;
    let unfit: Change = |w, _, d| w.give(d, &mac_id(7));
    let undecided: Change = |w, _, _| {
        let dai = w.dai();
        dai.delete_prefix(&dai.endpoint_addresses, &customer_key(CUSTOMER))
            .unwrap();
    };
    let shared: Change = |w, _, _| w.interfaces(2, &[(LAN, lan(1))], T);
    let fits: Change = |_, _, _| {};
    // The evidence of the open pair afterwards, and whether it is queued.
    for (name, change, evidence, queued) in [
        ("fits", fits, vec![], true),
        ("unfit", unfit, vec![same_name, same_endpoint], false),
        ("undecided", undecided, vec![same_name], false),
        ("shared", shared, vec![same_name], false),
    ] {
        for dismissed in [false, true] {
            let (mut w, own, other) = ready(true);
            let own = own.unwrap();
            for device in [own, other] {
                w.edit(device, |edit| edit.add_name("pc", NameSource::Dhcp, m(0)));
            }
            w.store
                .find_dai_duplicate_candidates(CUSTOMER, m(99))
                .unwrap();
            if dismissed {
                w.store
                    .dismiss_dai_duplicate_candidate(CUSTOMER, own, other, m(99))
                    .unwrap();
            }
            let before = w.candidates();
            assert_eq!(before.len(), 1);
            change(&mut w, Some(own), other);
            w.process(&[1], T);
            let pair = set(&[own, other]);
            assert_eq!(
                w.queue().contains_key(&pair),
                queued && !dismissed,
                "{name}"
            );
            if dismissed {
                assert_eq!(w.candidates(), before, "{name}");
            } else {
                let expected = (!evidence.is_empty())
                    .then(|| (State::Open, evidence.iter().copied().collect()));
                assert_eq!(w.candidates().remove(&pair), expected, "{name}");
            }
            w.assert_replays_write_nothing(T + MINUTE);
        }
    }
}

#[test]
fn a_candidate_of_an_endpoint_lasts_as_long_as_its_reason() {
    let run = |w: &World, now| {
        w.store
            .find_dai_duplicate_candidates(CUSTOMER, now)
            .unwrap();
    };
    let raised = || {
        let (mut w, own, other) = ready(true);
        w.give(other, &mac_id(7));
        w.process(&[1], T);
        (w, own.unwrap(), other)
    };
    // It stays without a common name, also with different OS families.
    let (w, own, other) = raised();
    run(&w, T + 1);
    assert_eq!(effect_of(&w, own, other), Effect::Candidate);
    let first_raised = w
        .store
        .dai_duplicate_candidates(CUSTOMER, false, &forward(None, 9), T)
        .unwrap()
        .rows[0]
        .first_raised;
    assert_eq!(first_raised, T);
    run(&w, T + 30 * DAY);
    assert_eq!(effect_of(&w, own, other), Effect::Candidate);
    run(&w, T + 30 * DAY + 1);
    assert_eq!(effect_of(&w, own, other), Effect::Nothing);
    drop(w);

    // Each other end of it.
    let ends: [Change; 4] = [
        |w, _, _| w.interfaces(2, &[(LAN, lan(1))], T),
        |w, _, d| w.edit(d, |edit| edit.set_verdict(Verdict::Ignored)),
        |w, e, _| w.edit(e.unwrap(), |edit| edit.set_activity(Activity::Hidden)),
        |w, _, _| {
            let row = import_row("asset", &[7], &[]);
            w.dai().import_devices(CUSTOMER, &[row], &T).unwrap();
        },
    ];
    for (nth, end) in ends.into_iter().enumerate() {
        let (mut w, own, other) = raised();
        end(&mut w, Some(own), other);
        run(&w, T + 1);
        assert_eq!(effect_of(&w, own, other), Effect::Nothing, "{nth}");
    }

    // It loses the evidence only, if it has another.
    let (w, own, other) = raised();
    for device in [own, other] {
        w.edit(device, |edit| edit.add_name("pc", NameSource::Dhcp, T));
    }
    let pair = set(&[own, other]);
    let evidence = |w: &World| w.candidates().remove(&pair).unwrap().1;
    run(&w, T + 1);
    let both = [
        DaiDuplicateEvidence::SameName,
        DaiDuplicateEvidence::SameEndpoint,
    ];
    assert_eq!(evidence(&w), BTreeSet::from(both));
    run(&w, T + 30 * DAY + 1);
    assert_eq!(
        evidence(&w),
        BTreeSet::from([DaiDuplicateEvidence::SameName])
    );
    drop(w);

    // Once all conditions hold, a run queues it.
    let (w, own, other) = raised();
    let row = import_row("asset", &[1], &[]);
    w.dai().import_devices(CUSTOMER, &[row], &T).unwrap();
    run(&w, T + 1);
    assert_eq!(effect_of(&w, own, other), Effect::Queued);
    let queued = w.queue();
    run(&w, T + 2);
    assert_eq!(w.queue(), queued);
    assert_eq!(w.merge(1, T + 3), (1, 0));
}

#[test]
fn the_candidates_of_endpoints_count_towards_the_limit() {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.give(other, &mac_id(7));
    w.process(&[1], T);
    let seen = |w: &World, device: Uuid| w.device(device).last_seen.unwrap();
    let latest = seen(&w, own).max(seen(&w, other));
    // 1,000 pairs by name, seen last before or after the one of the endpoint.
    let template = w.device(other);
    let dai = w.dai();
    let put_pairs = |last_seen: i64| {
        dai.write(|txn| {
            for n in 0..2_000_u128 {
                let row = DeviceRow {
                    identifiers: Vec::new(),
                    names: vec![DeviceName {
                        value: format!("pc{}", n / 2),
                        source: NameSource::Dhcp,
                        last_seen,
                    }],
                    last_seen: Some(last_seen),
                    ..template.clone()
                };
                Dai::put_row(
                    txn,
                    &dai.devices,
                    &device_key(CUSTOMER, id(10_000 + n)),
                    &row,
                )?;
            }
            Ok(())
        })
        .unwrap();
    };
    for (last_seen, stays) in [(latest - 1, true), (latest + 1, false)] {
        put_pairs(last_seen);
        w.store
            .find_dai_duplicate_candidates(CUSTOMER, T + 1)
            .unwrap();
        let candidates = w.candidates();
        assert_eq!(candidates.len(), 1_000);
        assert_eq!(candidates.contains_key(&set(&[own, other])), stays);
    }
}

#[test]
fn two_endpoints_of_a_device_do_not_undo_what_the_other_did() {
    // Endpoint 2, also on E, reports the MAC, but not the other one of D.
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1)), (LAN, lan(7))], T);
    w.give(other, &mac_id(7));
    w.reported(2, own_hw(2), m(50));
    w.put_on(2, own, m(50));
    w.interfaces(2, &[(LAN, lan(1))], T);
    w.had(2, "10.0.0.1", m(90), m(95));
    w.process(&[1, 2], T);
    assert_eq!(effect_of(&w, own, other), Effect::Queued);
    w.assert_replays_write_nothing(T);
    assert_eq!(w.merge(1, T), (1, 0));
}

#[test]
fn a_merge_whose_endpoint_was_moved_is_dropped() {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.process(&[1], T);
    let new = split_in(&w.dai(), own, &[endpoint_id(1)]).unwrap();
    assert_eq!(w.device_of(1), Some(new));
    assert_eq!(w.merge(1, T), (0, 0));
    assert_eq!(effect_of(&w, own, other), Effect::Nothing);
    assert_eq!(w.devices().len(), 3);
}

// ---- The queue ----

/// Returns a world with a device for each of `count` adapters of endpoint 1,
/// each seen at an address the endpoint had, processed at minute 20.
fn many_adapters(count: u8) -> (World, Vec<Uuid>) {
    let mut w = world();
    let addrs = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
    let mut devices = Vec::new();
    for (n, addr) in (1..=count).zip(addrs) {
        devices.push(w.leased(lan(n), addr, m(i64::from(n))));
        w.had(1, addr, m(0), m(10));
    }
    let adapters: Vec<_> = (1..=count).map(|n| (LAN, lan(n))).collect();
    w.interfaces(1, &adapters, m(19));
    w.alive(1, m(20));
    (w, devices)
}

#[test]
fn a_pc_with_several_devices_ends_as_the_first_created() {
    let (w, devices) = many_adapters(4);
    let queued_merges = |w: &World| {
        let status = w.store.dai_host_collection_status(CUSTOMER, NOW).unwrap();
        status.queued_merges
    };
    assert_eq!(w.device_of(1), Some(devices[0]));
    let queue = w.queue();
    let pairs: BTreeSet<_> = devices[1..]
        .iter()
        .map(|d| set(&[devices[0], *d]))
        .collect();
    assert_eq!(queue.keys().cloned().collect::<BTreeSet<_>>(), pairs);
    assert_eq!(queued_merges(&w), 3);
    // No more than asked for at a time.
    assert_eq!(w.merge(0, m(21)), (0, 3));
    assert_eq!(w.merge(2, m(21)), (2, 1));
    assert_eq!(w.merge(10, m(22)), (1, 0));
    assert_eq!(w.merge(10, m(23)), (0, 0));
    assert_eq!(queued_merges(&w), 0);
    let left: Vec<_> = w.devices().into_keys().collect();
    assert_eq!(left, [devices[0]]);
    for n in 1..=4 {
        assert_eq!(w.owner(n), devices[0]);
    }
    w.assert_consistent();
}

#[test]
fn the_oldest_pair_is_handled_first_and_one_that_is_dropped_counts() {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.process(&[1], T);
    let later = w.leased(lan(2), "10.0.0.2", m(91));
    w.had(1, "10.0.0.2", m(91), m(95));
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1)), (LAN, lan(2))], T + 1);
    w.process(&[1], T + 2);
    assert_eq!(w.queue().len(), 2);
    // The first queued keeps its time when it is found again.
    assert_eq!(w.queue()[&set(&[own, other])].queued_at, T);
    w.give(other, &mac_id(7));
    assert_eq!(w.merge(1, T + 3), (0, 1));
    assert_eq!(effect_of(&w, own, other), Effect::Candidate);
    assert_eq!(effect_of(&w, own, later), Effect::Queued);
    assert_eq!(w.merge(1, T + 3), (1, 0));
    assert_eq!(w.holder(&mac_id(2)), Some(own));
}

#[test]
fn a_merge_of_a_queued_device_renames_the_pair() {
    // With a third one, and with each other.
    for with_third in [true, false] {
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        w.process(&[1], T);
        let queued = w.queue().into_values().next().unwrap();
        if with_third {
            let third = w.leased(lan(5), "10.0.0.5", m(2));
            merge_in(&w.dai(), third, &[own]).unwrap();
            let expected = BTreeMap::from([(set(&[third, other]), queued)]);
            assert_eq!(w.queue(), expected);
            assert_eq!(w.merge(1, T), (1, 0));
            assert_eq!(w.devices().into_keys().collect::<Vec<_>>(), [third]);
        } else {
            merge_in(&w.dai(), other, &[own]).unwrap();
            assert_eq!(w.queue(), BTreeMap::new());
            assert_eq!(w.device_of(1), Some(other));
        }
    }
    // Two pairs that become one keep the older time.
    let (w, devices) = many_adapters(3);
    let dai = w.dai();
    let pair = DevicePair::new(devices[0], devices[2]).unwrap();
    let older = QueueRow {
        queued_at: m(1),
        ..w.queue().into_values().next().unwrap()
    };
    w.put(DAI_MERGE_QUEUE, &pair.key(CUSTOMER), &older);
    merge_in(&dai, devices[1], &[devices[2]]).unwrap();
    let expected = BTreeMap::from([(set(&devices[..2]), older)]);
    assert_eq!(w.queue(), expected);
}

#[test]
fn nothing_is_merged_with_identification_off() {
    let (mut w, own, other) = ready(true);
    w.process(&[1], T);
    w.off();
    let before = w.written();
    assert_eq!(w.merge(10, T), (0, 1));
    assert_eq!(w.written(), before);
    assert_eq!(effect_of(&w, own.unwrap(), other), Effect::Queued);
}

#[test]
fn an_account_of_a_device_about_to_be_merged_is_not_disputed() {
    let value = account_id("PC1$@CORP.EXAMPLE");
    for matching in [true, false] {
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        w.give(other, &value);
        if !matching {
            let dai = w.dai();
            dai.delete_prefix(&dai.endpoint_addresses, &customer_key(CUSTOMER))
                .unwrap();
        }
        w.os_table(1, "member_workstation", "corp.example", "pc1", T);
        w.process(&[1], T);
        assert_eq!(w.disputes().is_empty(), matching);
        w.assert_replays_write_nothing(T + MINUTE);
        if matching {
            assert_eq!(w.merge(1, T + 1), (1, 0));
            assert_eq!(w.holder(&value), Some(own));
            assert_eq!(w.disputes(), BTreeMap::new());
        } else {
            assert_eq!(w.dispute(&value).devices, set(&[own, other]));
        }
    }
}

#[test]
fn a_pc_installed_over_wireless_and_plugged_in_the_next_day_is_one_device() {
    let mut w = world();
    let wireless = w.leased(wlan(9), "10.0.0.2", m(0));
    w.had(1, "10.0.0.2", m(0), m(0) + DAY);
    w.interfaces(1, &[(WLAN, wlan(9))], m(5));
    w.alive(1, m(5));
    assert_eq!(w.device_of(1), Some(wireless));
    let day = m(0) + DAY;
    w.leased(lan(1), "10.0.0.1", day);
    w.had(1, "10.0.0.1", day + MINUTE, day + 10 * MINUTE);
    w.interfaces(1, &[(WLAN, wlan(9)), (LAN, lan(1))], day + MINUTE);
    w.alive(1, day + 2 * MINUTE);
    assert_eq!(w.merge(10, day + 3 * MINUTE), (1, 0));
    assert_eq!(w.devices().into_keys().collect::<Vec<_>>(), [wireless]);
    assert_eq!(w.holder(&mac_id(1)), Some(wireless));
}

// ---- The order of the steps for the first device ----

#[test]
fn a_vdi_that_came_back_goes_before_a_device_that_fits() {
    let mut w = world();
    let fitting = w.leased(lan(2), "10.0.0.2", m(0));
    let former = w.leased(lan(1), "10.0.0.1", m(1));
    set_vdi_in(&w.dai(), 2, true);
    w.reported(2, own_hw(2), m(2));
    w.put_on(2, former, m(2));
    set_vdi_in(&w.dai(), 1, true);
    w.had(1, "10.0.0.2", m(0), m(5));
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(2))], m(10));
    w.alive(1, m(10));
    assert_ne!(former, fitting);
    assert_eq!(w.device_of(1), Some(former));
}

#[test]
fn a_device_that_fits_goes_before_waiting_for_another() {
    let mut w = world();
    let undecided = w.leased(lan(1), "10.0.0.1", m(0));
    let fitting = w.leased(lan(2), "10.0.0.2", m(30));
    // The endpoint reported nothing while the first was seen.
    w.had(1, "10.0.0.2", m(30), m(35));
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(2))], m(40));
    w.alive(1, m(40));
    assert_ne!(undecided, fitting);
    assert_eq!(w.device_of(1), Some(fitting));
    assert_eq!(effect_of(&w, undecided, fitting), Effect::Nothing);
}

#[test]
fn a_vdi_that_came_back_does_not_wait_for_another_device() {
    let mut w = world();
    let undecided = w.leased(lan(2), "10.0.0.2", m(0));
    let former = w.leased(lan(1), "10.0.0.1", m(1));
    set_vdi_in(&w.dai(), 2, true);
    w.reported(2, own_hw(2), m(2));
    w.put_on(2, former, m(2));
    set_vdi_in(&w.dai(), 1, true);
    w.interfaces(1, &[(LAN, lan(1)), (LAN, lan(2))], m(10));
    w.alive(1, m(10));
    assert_ne!(former, undecided);
    assert_eq!(w.device_of(1), Some(former));
}

// ---- Blocked pairs ----

#[test]
fn devices_an_operator_split_are_never_merged_again() {
    // Both devices, either merged with a third one, or both.
    for merges in 0..4 {
        let (mut w, own, _) = ready(true);
        let mut own = own.unwrap();
        w.process(&[1], T);
        assert_eq!(w.merge(1, T), (1, 0));
        let mut split = split_in(&w.dai(), own, &[mac_id(1)]).unwrap();
        assert_eq!(w.blocks(), BTreeSet::from([set(&[own, split])]));
        for (nth, device) in [&mut own, &mut split].into_iter().enumerate() {
            if merges & (1 << nth) != 0 {
                let n = 5 + u8::try_from(nth).unwrap();
                let third = w.leased(lan(n), ["10.0.0.5", "10.0.0.6"][nth], m(2));
                merge_in(&w.dai(), third, &[*device]).unwrap();
                *device = third;
            }
        }
        let expected = BTreeSet::from([set(&[own, split])]);
        assert_eq!(w.blocks(), expected);
        assert_eq!(w.device_of(1), Some(own));
        // The evidence is still there, so that only the block prevents a merge.
        w.confirmed(1, DaiHostTable::Interface, T + HOUR + 1);
        w.process(&[1], T + 2 * HOUR);
        w.store
            .find_dai_duplicate_candidates(CUSTOMER, T + 2 * HOUR)
            .unwrap();
        assert_eq!(w.merge(10, T + 2 * HOUR), (0, 0));
        assert_eq!(effect_of(&w, own, split), Effect::Nothing);
        assert_eq!(w.holder(&mac_id(1)), Some(split));
        // The history period does not end it.
        w.retention(T + 400 * DAY);
        assert_eq!(w.blocks(), expected);
        // An operator may merge them.
        merge_in(&w.dai(), own, &[split]).unwrap();
        assert_eq!(w.blocks(), BTreeSet::new());
    }
}

#[test]
fn splits_and_merges_need_no_settings() {
    let (mut w, own, _) = ready(true);
    let own = own.unwrap();
    w.process(&[1], T);
    assert_eq!(w.merge(1, T), (1, 0));
    let settings = w.dai().settings(CUSTOMER).unwrap();
    let forget = |w: &World| {
        let dai = w.dai();
        dai.write(|txn| Dai::delete_row(txn, &dai.settings, &customer_key(CUSTOMER)))
            .unwrap();
        assert_eq!(w.rows_of(DAI_CUSTOMER_SETTINGS, CUSTOMER), Vec::new());
    };
    forget(&w);
    let [first, second] = [("first", &[5, 6][..]), ("second", &[7])].map(|(asset, macs)| {
        let row = import_row(asset, macs, &[]);
        w.dai().import_devices(CUSTOMER, &[row], &T).unwrap();
        w.holder(&mac_id(macs[0])).unwrap()
    });
    // The asset id stays, so the device of the other asset can absorb the rest.
    let imported = split_in(&w.dai(), first, &[mac_id(6)]).unwrap();
    let split = split_in(&w.dai(), own, &[mac_id(1)]).unwrap();
    let kept = set(&[own, split]);
    let blocks = BTreeSet::from([set(&[first, imported]), kept.clone()]);
    assert_eq!(w.blocks(), blocks);
    // One of the pair is absorbed by a third device.
    assert_eq!(
        merge_in(&w.dai(), second, &[imported]).unwrap(),
        second,
        "the survivor"
    );
    let blocks = BTreeSet::from([set(&[first, second]), kept]);
    assert_eq!(w.blocks(), blocks);
    assert_eq!(w.merge(10, T), (0, 0));

    // With settings again, only the block prevents a merge.
    let dai = w.dai();
    dai.write(|txn| dai.put_settings(txn, CUSTOMER, &settings))
        .unwrap();
    w.confirmed(1, DaiHostTable::Interface, T + HOUR + 1);
    w.process(&[1], T + 2 * HOUR);
    assert_eq!(w.merge(10, T + 2 * HOUR), (0, 0));
    assert_eq!(effect_of(&w, own, split), Effect::Nothing);
    assert_eq!(w.blocks(), blocks);

    // An operator may merge them.
    forget(&w);
    merge_in(&w.dai(), own, &[split]).unwrap();
    assert_eq!(w.blocks(), BTreeSet::from([set(&[first, second])]));
    w.assert_consistent();
}

// ---- Races ----

#[test]
fn a_merge_racing_another_write_has_the_result_of_one_after_the_other() {
    type Race = fn(&Dai<'_>, Uuid, Uuid);
    // What the other write does, and whether the pair is merged after it.
    let races: [(&str, Race, bool); 7] = [
        (
            "merge",
            |dai, e, d| {
                merge_in(dai, d, &[e]).unwrap();
            },
            false,
        ),
        (
            "split",
            |dai, e, _| {
                split_in(dai, e, &[endpoint_id(1)]).unwrap();
            },
            false,
        ),
        (
            "import",
            |dai, _, _| {
                let row = import_row("asset", &[1, 7], &[]);
                dai.import_devices(CUSTOMER, &[row], &T).unwrap();
            },
            false,
        ),
        (
            "verdict",
            |dai, _, d| {
                dai.set_device_states(CUSTOMER, &[d], Some(DaiVerdict::Ignored), None, &T)
                    .unwrap();
            },
            false,
        ),
        (
            "observation",
            |dai, _, _| {
                // The MAC is seen where the endpoint is not.
                enqueue_in(dai, B, m(90), &arp("10.0.0.1"), m(90), m(94));
                dai.apply_slot(B, m(90), 10, T).unwrap();
            },
            true,
        ),
        (
            "settings",
            |dai, _, _| {
                let mut stored = dai.settings(CUSTOMER).unwrap();
                stored.device_account_identification = false;
                dai.write(|txn| {
                    dai.lock_customer(txn, CUSTOMER)?;
                    dai.put_settings(txn, CUSTOMER, &stored)
                })
                .unwrap();
            },
            false,
        ),
        ("processing", |dai, _, _| process_in(dai, &[1], T), true),
    ];
    for (name, race, merged) in races {
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        w.process(&[1], T);
        set_before_operation_commit_hook(Box::new(move |db| race(&open_dai(db), own, other)));
        let (count, _) = w.merge(1, T);
        assert_eq!(count, usize::from(merged), "{name}");
        w.assert_consistent();
        let devices = w.devices();
        for pair in w
            .queue()
            .into_keys()
            .chain(w.candidates().into_keys())
            .chain(w.blocks())
        {
            assert!(pair.iter().all(|d| devices.contains_key(d)), "{name}");
        }
        if name == "observation" {
            assert_eq!(w.binding("10.0.0.1", m(90)).last_strong, m(90));
        }
    }
}

#[test]
fn a_dismissal_racing_a_merge_or_the_processing_counts() {
    // The pair is a candidate, and meets all conditions by now.
    let candidate = || {
        let (mut w, own, other) = ready(true);
        w.give(other, &mac_id(7));
        w.process(&[1], T);
        let row = import_row("asset", &[1], &[]);
        w.dai().import_devices(CUSTOMER, &[row], &T).unwrap();
        w.confirmed(1, DaiHostTable::Interface, T + HOUR + 1);
        (w, own.unwrap(), other)
    };
    let (mut w, own, other) = candidate();
    set_before_commit_hook(Box::new(move |db| {
        open_dai(db)
            .dismiss_duplicate_candidate(CUSTOMER, own, other, T)
            .unwrap();
    }));
    w.process(&[1], T + 2 * HOUR);
    assert_eq!(w.queue(), BTreeMap::new());
    assert_eq!(w.candidates()[&set(&[own, other])].0, State::Dismissed);
    drop(w);

    // The other way round there is nothing left to dismiss.
    let (w, own, other) = candidate();
    set_before_operation_commit_hook(Box::new(|db| process_in(&open_dai(db), &[1], T + 2 * HOUR)));
    let refused = w
        .store
        .dismiss_dai_duplicate_candidate(CUSTOMER, own, other, T);
    assert!(refused.is_err());
    assert_eq!(effect_of(&w, own, other), Effect::Queued);
}

#[test]
fn processing_racing_another_write_of_a_device_sees_it() {
    type Race = fn(&Dai<'_>, Uuid, Uuid);
    let races: [(&str, Race); 4] = [
        ("merge", |dai, e, d| {
            merge_in(dai, d, &[e]).unwrap();
        }),
        ("split", |dai, e, _| {
            split_in(dai, e, &[wlan_id(9)]).unwrap();
        }),
        ("import", |dai, _, _| {
            let row = import_row("asset", &[1, 7], &[]);
            dai.import_devices(CUSTOMER, &[row], &T).unwrap();
        }),
        ("observation", |dai, _, _| {
            let lease = long_ack(m(94), "10.0.0.8", 1);
            enqueue_in(dai, B, m(90), &lease.body(), m(94), m(94));
            dai.apply_slot(B, m(90), 10, T).unwrap();
        }),
    ];
    for (name, race) in races {
        // One after the other.
        let (mut w, own, other) = ready(true);
        race(&w.dai(), own.unwrap(), other);
        w.process(&[1], T);
        let expected = (w.queue().len(), w.candidates().len());
        drop(w);
        // At the same time.
        let (mut w, own, other) = ready(true);
        let own = own.unwrap();
        set_before_commit_hook(Box::new(move |db| race(&open_dai(db), own, other)));
        w.process(&[1], T);
        assert_eq!((w.queue().len(), w.candidates().len()), expected, "{name}");
        w.assert_consistent();
        w.assert_replays_write_nothing(T + MINUTE);
    }
    // A merge that scanned the pairs before the processing queued one.
    let (w, own, other) = ready(true);
    let third = w.leased(lan(5), "10.0.0.5", m(2));
    set_before_operation_commit_hook(Box::new(|db| process_in(&open_dai(db), &[1], T)));
    merge_in(&w.dai(), third, &[other]).unwrap();
    assert!(w.queue().keys().all(|pair| !pair.contains(&other)));
    assert_eq!(w.queue().len(), 1);
    assert!(w.queue().contains_key(&set(&[own.unwrap(), third])));
}

#[test]
fn an_observation_that_creates_the_device_of_a_mac_first_is_not_lost() {
    let mut w = world();
    w.interfaces(1, &[(LAN, lan(1))], m(0));
    w.report(1, own_hw(1), m(0));
    set_before_commit_hook(Box::new(|db| {
        let dai = open_dai(db);
        enqueue_in(
            &dai,
            A,
            m(0),
            &long_ack(m(0), "10.0.0.1", 1).body(),
            m(0),
            m(0),
        );
        dai.apply_slot(A, m(0), 10, m(0)).unwrap();
    }));
    w.process(&[1], m(1));
    // The endpoint waits for evidence, as if the device had been there.
    assert_eq!(w.device_of(1), None);
    assert_eq!(w.devices().len(), 1);
    w.assert_consistent();
}

// ---- Retention, deletion and backups ----

#[test]
fn retention_deletes_old_macs_and_the_pairs_of_missing_devices() {
    let (mut w, own, other) = ready(true);
    let own = own.unwrap();
    w.process(&[1], T);
    let split = split_in(&w.dai(), own, &[wlan_id(9)]).unwrap();
    let gone = id(99);
    for (family, a, b) in [
        (DAI_MERGE_QUEUE, own, gone),
        (DAI_MERGE_BLOCKS, own, gone),
        (DAI_MERGE_BLOCKS, gone, id(98)),
    ] {
        let key = DevicePair::new(a, b).unwrap().key(CUSTOMER);
        let row = w.queue().into_values().next().unwrap();
        if family == DAI_MERGE_QUEUE {
            w.put(family, &key, &row);
        } else {
            w.put(family, &key, &());
        }
    }
    w.retention(T + 180 * DAY);
    assert_eq!(
        w.queue().into_keys().collect::<Vec<_>>(),
        [set(&[own, other])]
    );
    assert_eq!(w.blocks(), BTreeSet::from([set(&[own, split])]));
    assert!(w.macs_of(1).contains_key(&mac_id(1).value));
    w.retention(T + 180 * DAY + 1);
    assert_eq!(w.macs_of(1), BTreeMap::new());
    assert_eq!((w.queue().len(), w.blocks().len()), (1, 1));
}

/// Gives [`OTHER`] a row of each of the three tables and returns them.
fn rows_of_the_other(w: &World) -> Vec<Vec<RawRow>> {
    let pair = DevicePair::new(id(1), id(2)).unwrap().key(OTHER);
    w.put(DAI_MERGE_BLOCKS, &pair, &());
    let queued = QueueRow {
        queued_at: T,
        endpoint: id(THEIRS),
        mac: mac_id(1).value,
    };
    w.put(DAI_MERGE_QUEUE, &pair, &queued);
    let row = (T, T, 0_u8);
    w.put(
        DAI_HOST_MACS,
        &host_mac_key(OTHER, &mac_id(1).value, id(THEIRS)),
        &row,
    );
    LINK_FAMILIES.map(|family| w.rows_of(family, OTHER)).into()
}

#[test]
fn deleting_a_customer_leaves_none_of_the_three_tables() {
    type During = fn(&Dai<'_>);
    let process: During = |dai| {
        let snapshot = table_of(1, nics(&[(WLAN, wlan(9)), (LAN, lan(1))]), "pc", T);
        dai.store_host_snapshot(&snapshot, T).unwrap();
        dai.store_endpoint_report(&report_of(1, own_hw(1), T))
            .unwrap();
        process_in(dai, &[1], T);
    };
    let merge: During = |dai| {
        dai.merge_queued(CUSTOMER, 10, T).unwrap();
    };
    for (nth, during) in [process, merge].into_iter().enumerate() {
        for early in [true, false] {
            let (mut w, own, _) = ready(true);
            w.process(&[1], T);
            split_in(&w.dai(), own.unwrap(), &[wlan_id(9)]).unwrap();
            let theirs = rows_of_the_other(&w);
            for family in LINK_FAMILIES {
                assert_ne!(w.rows_of(family, CUSTOMER), Vec::new(), "{family}");
            }
            // After the devices were deleted, or right before the settings go.
            if early {
                set_address_read_hook(Box::new(move |db| during(&open_dai(db))));
            } else {
                set_before_commit_hook(Box::new(move |db| during(&open_dai(db))));
            }
            w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
            for family in LINK_FAMILIES.into_iter().chain([
                DAI_DEVICES,
                DAI_DEVICE_IDENTIFIERS,
                DAI_DEVICE_CHANGES,
                DAI_ENDPOINTS,
                crate::tables::DAI_DUPLICATE_CANDIDATES,
                crate::tables::DAI_UNKNOWN_FINGERPRINT_DEVICES,
            ]) {
                assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{nth} {family}");
            }
            assert_eq!(LINK_FAMILIES.map(|f| w.rows_of(f, OTHER)).to_vec(), theirs);
        }
    }
}

/// The tables a split or a merge racing a customer deletion writes, whose rows
/// of another customer it leaves as they are.
const RACED_FAMILIES: [&str; 5] = [
    DAI_HOST_MACS,
    DAI_MERGE_QUEUE,
    DAI_MERGE_BLOCKS,
    DAI_DEVICE_ALIASES,
    DAI_SITE_POLICY_GUARD,
];

/// Gives [`OTHER`] a row of each of [`RACED_FAMILIES`] and returns them.
fn raced_rows_of_the_other(w: &World) -> Vec<Vec<RawRow>> {
    rows_of_the_other(w);
    let alias = AliasRow {
        current: id(2),
        time: T,
        reason: AliasReason::Merged,
    };
    w.put(DAI_DEVICE_ALIASES, &alias_key(OTHER, id(1)), &alias);
    w.put(DAI_SITE_POLICY_GUARD, &customer_key(OTHER), &7_u64);
    let rows = RACED_FAMILIES.map(|family| w.rows_of(family, OTHER));
    assert!(rows.iter().all(|rows| !rows.is_empty()));
    rows.into()
}

/// Asserts that a deletion left no row of [`CUSTOMER`] that a split or a merge
/// writes, and the rows `theirs` of [`OTHER`].
fn assert_deleted(w: &World, theirs: &[Vec<RawRow>], name: &str) {
    for family in RACED_FAMILIES.into_iter().chain(DEVICE_FAMILIES).chain([
        DAI_ENDPOINTS,
        crate::tables::DAI_DUPLICATE_CANDIDATES,
        crate::tables::DAI_UNKNOWN_FINGERPRINT_DEVICES,
    ]) {
        if family != crate::tables::DAI_RESOLVER_POINTS {
            assert_eq!(w.rows_of(family, CUSTOMER), Vec::new(), "{name}: {family}");
        }
    }
    let left = RACED_FAMILIES.map(|family| w.rows_of(family, OTHER));
    assert_eq!(left.as_slice(), theirs, "{name}");
}

fn assert_unknown_device(result: &anyhow::Result<Uuid>, name: &str) {
    let error = result.as_ref().expect_err(name);
    assert!(
        matches!(
            error.downcast_ref(),
            Some(DaiDeviceError::UnknownDevice { .. })
        ),
        "{name}: {error:?}"
    );
}

/// The devices [`recreate`] creates: `own` of endpoint 1, which an operator
/// split another one from, and the imported `third`.
#[derive(Clone, Copy)]
struct Recreated {
    own: Uuid,
    third: Uuid,
}

/// Creates devices by the processing of endpoint 1 and by an import, and a
/// blocked pair by a split.
fn recreate(dai: &Dai<'_>) -> Recreated {
    let snapshot = table_of(1, nics(&[(WLAN, wlan(9)), (LAN, lan(1))]), "pc", T);
    dai.store_host_snapshot(&snapshot, T).unwrap();
    dai.store_endpoint_report(&report_of(1, own_hw(1), T))
        .unwrap();
    process_in(dai, &[1], T);
    let row = import_row("asset", &[5], &[]);
    dai.import_devices(CUSTOMER, &[row], &T).unwrap();
    let holder = |id: &Identifier| {
        let row = dai.read(|txn| dai.identifier_in(txn, CUSTOMER, id));
        row.unwrap().and_then(|row| row.device).unwrap()
    };
    let own = holder(&endpoint_id(1));
    assert_eq!(holder(&mac_id(1)), own);
    split_in(dai, own, &[wlan_id(9)]).unwrap();
    Recreated {
        own,
        third: holder(&mac_id(5)),
    }
}

/// An operation of an operator on [`Recreated`] devices.
type Operation = fn(&Dai<'_>, Recreated) -> anyhow::Result<Uuid>;

/// Splits a device, which adds a device and a blocked pair.
const SPLIT: Operation = |dai, devices| split_in(dai, devices.own, &[mac_id(1)]);
/// Merges a device of a blocked pair into a third one, which moves the pair to
/// another key and adds an alias.
const MERGE: Operation = |dai, devices| merge_in(dai, devices.third, &[devices.own]);

#[test]
fn a_split_or_a_merge_during_the_final_cleanup_leaves_nothing() {
    // The table, or the first one, and the step of its deletion at which the
    // operation runs, after the settings are gone; and whether it still finds
    // the devices.
    let cases = [
        (
            "split after the blocks were deleted",
            Some(DAI_MERGE_BLOCKS),
            PrefixStep::Deleted,
            SPLIT,
            false,
        ),
        (
            "split after the devices were listed",
            Some(DAI_DEVICES),
            PrefixStep::Listed,
            SPLIT,
            true,
        ),
        (
            "merge after the blocks were listed",
            Some(DAI_MERGE_BLOCKS),
            PrefixStep::Listed,
            MERGE,
            false,
        ),
        (
            "merge after the settings were deleted",
            None,
            PrefixStep::Listed,
            MERGE,
            true,
        ),
        (
            "merge after the devices were listed",
            Some(DAI_DEVICES),
            PrefixStep::Listed,
            MERGE,
            true,
        ),
    ];
    for (name, table, step, operation, found) in cases {
        let (mut w, _, _) = ready(true);
        w.process(&[1], T);
        let theirs = raced_rows_of_the_other(&w);
        let result = Rc::new(RefCell::new(None));
        let sink = Rc::clone(&result);
        // Right before the settings go, after the devices were deleted.
        set_before_commit_hook(Box::new(move |db| {
            let devices = recreate(&open_dai(db));
            set_prefix_hook(Box::new(move |db, map, at| {
                let here = at == step
                    && table.is_none_or(|table| std::ptr::eq(map.cf, db.cf_handle(table).unwrap()));
                if here {
                    let dai = open_dai(db);
                    let settings = dai.read(|txn| dai.stored_settings(txn, CUSTOMER));
                    assert_eq!(settings.unwrap(), None);
                    *sink.borrow_mut() = Some(operation(&dai, devices));
                }
                here
            }));
        }));
        w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        assert!(!clear_prefix_hook(), "{name}: the operation did not run");
        assert_deleted(&w, &theirs, name);
        let result = result.borrow_mut().take().unwrap();
        if found {
            result.unwrap();
        } else {
            assert_unknown_device(&result, name);
        }
    }
}

#[test]
fn splits_during_every_deletion_of_the_devices_leave_nothing() {
    let (w, _, _) = ready(true);
    let theirs = raced_rows_of_the_other(&w);
    let splits = Rc::new(RefCell::new(0));
    let sink = Rc::clone(&splits);
    set_before_commit_hook(Box::new(move |db| {
        let dai = open_dai(db);
        let row = import_row("asset", &[5, 6, 7, 8], &[]);
        dai.import_devices(CUSTOMER, &[row], &T).unwrap();
        let holder = dai.read(|txn| dai.identifier_in(txn, CUSTOMER, &mac_id(5)));
        let mut device = holder.unwrap().unwrap().device.unwrap();
        // Each splits the device the one before it created.
        let mut chosen = vec![mac_id(6), mac_id(7), mac_id(8)];
        set_prefix_hook(Box::new(move |db, map, step| {
            let devices = db.cf_handle(DAI_DEVICES).unwrap();
            if step == PrefixStep::Listed && std::ptr::eq(map.cf, devices) {
                device = split_in(&open_dai(db), device, &chosen).unwrap();
                chosen.remove(0);
                *sink.borrow_mut() += 1;
            }
            chosen.is_empty()
        }));
    }));
    w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert!(!clear_prefix_hook());
    assert_eq!(*splits.borrow(), 3);
    assert_deleted(&w, &theirs, "splits");
}

#[test]
fn a_split_or_a_merge_under_way_during_a_deletion_is_refused() {
    for (name, operation) in [("split", SPLIT), ("merge", MERGE)] {
        let (w, _, _) = ready(true);
        w.store.delete_dai_customer(CUSTOMER, &[]).unwrap();
        // The devices are those of a customer with settings again.
        let dai = w.dai();
        let settings = DaiSettings {
            device_account_identification: true,
            ..DaiSettings::default()
        };
        dai.write(|txn| dai.put_settings(txn, CUSTOMER, &settings))
            .unwrap();
        let devices = recreate(&dai);
        let theirs = raced_rows_of_the_other(&w);
        set_before_operation_commit_hook(Box::new(|db| {
            open_dai(db).delete_customer(CUSTOMER, &[]).unwrap();
        }));
        assert_unknown_device(&operation(&dai, devices), name);
        assert_deleted(&w, &theirs, name);
    }
}

#[test]
fn a_backup_keeps_the_three_tables() {
    let (mut w, own, _) = ready(true);
    w.process(&[1], T);
    split_in(&w.dai(), own.unwrap(), &[wlan_id(9)]).unwrap();
    let before = LINK_FAMILIES.map(|family| w.rows_of(family, CUSTOMER));
    assert!(before.iter().all(|rows| !rows.is_empty()));
    let World { mut f, .. } = w;
    let store = Rc::get_mut(&mut f.store).unwrap();
    store.backup(true, 1).unwrap();
    store.delete_dai_customer(CUSTOMER, &[]).unwrap();
    store.restore_from_latest_backup().unwrap();
    let after = LINK_FAMILIES.map(|family| f.rows_of(family, CUSTOMER));
    assert_eq!(after, before);
}
