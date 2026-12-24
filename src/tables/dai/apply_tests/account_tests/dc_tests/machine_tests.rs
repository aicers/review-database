//! Tests of the machine accounts in the logs of domain controllers: what they do to
//! the bindings and devices, compared with a verified O4 at the same place and time.

use review_protocol::types::DaiAcctStatus;

use super::super::super::super::{
    binding::Bindings,
    host_evidence::{HostEvidenceBody, HostEvidenceRow, decode_host_evidence_key},
};
use super::super::super::{arp_tests::arp, kind_tests::dhcpv6, radius_tests::radius};
use super::*;
use crate::{
    DaiDeviceContextEdit, DaiSharedIpEntry,
    tables::{DAI_CONFLICTS, DAI_IP_STATE},
};

/// The address of the machines.
const X: &str = "10.0.0.1";
const V6: &str = "10.0.0.6";
/// The machine account of the tests, in the confirmed realm, so that an O4 of it is
/// verified.
const PC: Tk = Tk {
    name: "pc1$",
    domain: Some("corp.example"),
    rid: None,
    client: X,
    ..ALICE
};
const ACCOUNT: &str = "PC1$@CORP.EXAMPLE";

/// How the machine account is told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum By {
    Sensor,
    Controller,
}

/// Returns the identifier of the machine account `value`.
fn account_id(value: &str) -> Identifier {
    Identifier {
        kind: IdentifierKind::MachineAccount,
        value: value.to_string(),
    }
}

/// Returns [`directory`] whose endpoint [`DC`] is a confirmed domain controller of no
/// known domain.
fn office() -> Fixture {
    let f = directory();
    for n in [DC, DC2] {
        f.put_os(n, CONTROLLER, Some("corp.example"), NOON);
    }
    f
}

/// A binding: its address, start, effective end, end, kind, and the identifiers of
/// its device.
type Held = (IpAddr, i64, i64, Option<i64>, u8, Vec<String>);

/// What the machine account and everything before it left, without the ids that
/// differ between two fixtures.
#[derive(Debug, Eq, PartialEq)]
struct Outcome {
    bindings: Vec<Held>,
    /// The identifiers of the device that holds the account, and when it was confirmed.
    holder: Option<(Vec<String>, i64)>,
    /// The identifiers, the first and the last time of each device.
    devices: BTreeSet<(Vec<String>, Option<i64>, Option<i64>)>,
    conflicts: usize,
}

impl Fixture {
    fn held_values(&self, device: Uuid) -> Vec<String> {
        let mut values: Vec<String> = self
            .device(device)
            .identifiers
            .into_iter()
            .map(|id| id.value)
            .collect();
        values.sort_unstable();
        values
    }

    fn outcome(&self) -> Outcome {
        Outcome {
            bindings: self
                .binding_rows(CUSTOMER)
                .into_iter()
                .map(|(_, ip, start, row)| {
                    let macs = self.held_values(row.device);
                    let end = row.effective_end();
                    (ip, start, end, row.end, row.evidence_kind, macs)
                })
                .collect(),
            holder: self
                .identifier(&account_id(ACCOUNT))
                .and_then(|row| Some((self.held_values(row.device?), row.last_confirmed))),
            devices: self
                .devices()
                .into_iter()
                .map(|(id, row)| (self.held_values(id), row.first_seen, row.last_seen))
                .collect(),
            conflicts: self.count(DAI_CONFLICTS),
        }
    }

    /// Has the machine account seen at `client` from `first` to `last`.
    fn machine(&self, by: By, client: &'static str, first: i64, last: i64) {
        match by {
            By::Sensor => self.observed(A, &verified(client, "pc1$"), first, last),
            By::Controller => self.tickets_at(
                &[Tk {
                    client,
                    first,
                    last,
                    ..PC
                }],
                last,
            ),
        }
    }

    /// Derives the bindings of `addr` again from the start.
    fn recompute_at(&self, addr: &str) {
        let site = self.store.ensure_default_site(CUSTOMER).unwrap();
        let dai = self.dai();
        dai.write(|txn| {
            let lock = dai.lock_ip_state(txn, CUSTOMER, &site, ip(addr))?;
            let stored = dai.bindings_in(txn, CUSTOMER, &site, ip(addr))?;
            let mut current = Bindings(stored.clone(), Vec::new());
            let address = (site.as_str(), ip(addr));
            dai.replay_bindings(txn, CUSTOMER, address, &mut current, i64::MIN, NOON)?;
            dai.write_bindings(txn, CUSTOMER, &site, ip(addr), &stored, &current.0)?;
            dai.write_ip_state(txn, &lock)
        })
        .unwrap();
    }

    fn share_address(&self, addr: &str, time: i64) {
        let site = self.store.ensure_default_site(CUSTOMER).unwrap();
        let entry = DaiSharedIpEntry {
            site,
            ip: ip(addr),
            memo: String::new(),
            owner_device: None,
        };
        let revision = self.store.dai_shared_ips(CUSTOMER).unwrap().revision;
        self.dai()
            .replace_shared_ips(CUSTOMER, revision, &[entry], time)
            .unwrap();
    }

    /// Returns the stored machine accounts: the domain controller, the first and the
    /// last time.
    fn machine_rows(&self) -> Vec<(u128, i64, i64)> {
        self.rows_of(DAI_HOST_EVIDENCE, CUSTOMER)
            .into_iter()
            .filter_map(|(key, value)| {
                let (_, _, _, first) = decode_host_evidence_key(&key).unwrap();
                let row: HostEvidenceRow = deserialize(&value).unwrap();
                match row.body {
                    HostEvidenceBody::DcMachineAccount { dc, account } => {
                        assert_eq!(account, ACCOUNT);
                        Some((dc.as_u128(), first, row.last))
                    }
                    HostEvidenceBody::EndpointReport { .. } => None,
                }
            })
            .collect()
    }

    /// Has the reports of endpoint 3 bind its address [`X`], on a device with the MAC
    /// 7, from `time` on.
    fn reports(&self, time: i64) {
        self.host_on(3, 7, "10.0.0.70", NOON - DAY);
        let report = |received_at| DaiEndpointReport {
            endpoint: id(3),
            received_at,
            hardware: DaiEndpointHardware {
                machine_id_hash: [3; 32],
                smbios_uuid: None,
                smbios_serial: None,
            },
            audit_policy: DaiAuditPolicyState::Applied,
            os_family: DaiHostOsFamily::Linux,
            addresses: vec![ip(X)],
        };
        for minute in [0, 5, 10] {
            let at = time + minute * MINUTE;
            self.store.store_dai_endpoint_report(&report(at)).unwrap();
            self.process_dc(&[3], at + 15 * MINUTE);
        }
    }
}

/// Asserts that a machine account a domain controller logged leaves what a verified
/// O4 does in its place in `scenario`, also after a recomputation, and returns that.
fn alike(name: &str, addr: &str, scenario: impl Fn(&Fixture, By)) -> Outcome {
    let [sensor, controller] = [By::Sensor, By::Controller].map(|by| {
        let f = office();
        scenario(&f, by);
        let outcome = f.outcome();
        f.recompute_at(addr);
        let again = f.outcome();
        assert_eq!(again.bindings, outcome.bindings, "{name} {by:?} recomputed");
        outcome
    });
    assert_eq!(controller, sensor, "{name}");
    controller
}

// ---- As a verified O4 ----

#[test]
fn a_machine_account_does_what_a_verified_o4_does_at_each_kind_of_binding() {
    let secs = Some(3600);
    let lease = |time, mac| Lease {
        secs,
        ..Lease::ack(time, X, mac)
    };
    let extended = |outcome: &Outcome, addr: &str| {
        let found = outcome
            .bindings
            .iter()
            .find(|binding| binding.0 == ip(addr))
            .expect("a binding");
        found.2
    };
    let dhcp = alike("DHCP", X, |f, by| {
        f.applied(A, &lease(NOON, 2));
        f.machine(by, X, m(30), m(31));
    });
    // Two leases from the last time on.
    assert_eq!(extended(&dhcp, X), m(31) + 2 * HOUR);
    assert_eq!(dhcp.holder.as_ref().unwrap().1, m(31));

    let v6 = alike("DHCPv6", V6, |f, by| {
        f.applied(A, &Lease::ack(NOON - HOUR, "10.0.0.90", 9));
        f.observed(A, &dhcpv6(NOON, V6, None), NOON, NOON);
        f.machine(by, V6, m(10), m(10));
    });
    assert!(v6.holder.is_some());

    let radius = alike("RADIUS", X, |f, by| {
        f.observed(A, &radius(NOON, DaiAcctStatus::Start, Some(X)), NOON, NOON);
        f.machine(by, X, m(10), m(10));
    });
    assert!(radius.holder.is_some());

    let arp = alike("ARP", X, |f, by| {
        f.observed(A, &arp(4, X), NOON, NOON);
        f.machine(by, X, m(10), m(10));
    });
    assert_eq!(arp.holder, None, "an ARP binding attaches none");

    let reported = alike("a report", X, |f, by| {
        f.reports(NOON);
        f.machine(by, X, m(20), m(20));
    });
    assert!(reported.holder.is_some());
    assert_eq!(extended(&reported, X), m(20) + HOUR);
}

#[test]
fn a_machine_account_without_a_covering_binding_creates_nothing() {
    let none = alike("no binding", X, |f, by| f.machine(by, X, m(1), m(1)));
    assert_eq!((none.bindings.len(), none.devices.len()), (0, 0));
    assert_eq!(none.holder, None);
    let ended = alike("an ended binding", X, |f, by| {
        f.applied(A, &Lease::ack(NOON, X, 2));
        f.applied(A, &Lease::release(m(5), X, 2));
        f.machine(by, X, m(10), m(10));
    });
    assert_eq!(ended.holder, None);
    // It is stored all the same.
    let f = office();
    f.machine(By::Controller, X, m(1), m(2));
    assert_eq!(f.machine_rows(), [(DC, m(1), m(2))]);
    assert_eq!(f.account_list(), [ACCOUNT]);
}

#[test]
fn a_machine_account_of_another_device_is_a_conflict() {
    let outcome = alike("another holder", X, |f, by| {
        let lease = Lease {
            secs: Some(3600),
            ..Lease::ack(NOON, "10.0.0.2", 3)
        };
        f.applied(A, &lease);
        f.machine(by, "10.0.0.2", m(5), m(5));
        f.applied(
            A,
            &Lease {
                ip: X,
                ..Lease::ack(m(10), X, 2)
            },
        );
        f.machine(by, X, m(12), m(12));
    });
    assert_eq!(outcome.conflicts, 1);
    assert_eq!(outcome.holder.unwrap().1, m(5));
}

#[test]
fn a_machine_account_at_a_shared_address_only_confirms() {
    let outcome = alike("a shared address", X, |f, by| {
        let lease = Lease {
            secs: Some(3600),
            ..Lease::ack(NOON, "10.0.0.2", 3)
        };
        f.applied(A, &lease);
        f.machine(by, "10.0.0.2", m(5), m(5));
        f.share_address(X, m(6));
        f.machine(by, X, m(10), m(10));
        // One no device holds stays without.
        f.observed(A, &verified(X, "other$"), m(11), m(11));
    });
    assert_eq!(outcome.holder.unwrap().1, m(10));
    assert_eq!(outcome.bindings.len(), 1);
}

#[test]
fn a_late_machine_account_is_applied_in_its_place() {
    // After later evidence of the same device, and of another one.
    alike("late", X, |f, by| {
        f.applied(A, &Lease::ack(NOON, X, 2));
        f.applied(A, &Lease::ack(m(8), X, 2));
        f.machine(by, X, m(6), m(7));
    });
    let taken = alike("late at another's", X, |f, by| {
        f.applied(A, &Lease::ack(NOON, X, 2));
        f.applied(A, &Lease::ack(m(20), X, 3));
        f.machine(by, X, m(8), m(8));
    });
    // The first binding, extended by it, still holds until the second starts.
    let spans: Vec<_> = taken.bindings.iter().map(|b| (b.1, b.2)).collect();
    assert_eq!(spans[0], (NOON, m(18)));
    assert_eq!(spans[1].0, m(20));

    // And before evidence that arrives late.
    alike("evidence that comes late", X, |f, by| {
        f.applied(A, &Lease::ack(NOON, X, 2));
        f.machine(by, X, m(9), m(9));
        f.applied(A, &Lease::ack(m(4), X, 2));
        f.applied(A, &Lease::release(m(15), X, 2));
    });
}

#[test]
fn at_one_time_a_machine_account_comes_after_the_sensors_and_before_the_reports() {
    for lease_first in [true, false] {
        let f = office();
        let lease = |f: &Fixture| f.applied(A, &Lease::ack(NOON, X, 2));
        if lease_first {
            lease(&f);
            f.machine(By::Controller, X, NOON, NOON);
            assert_eq!(f.held_values(f.owner(2)).len(), 2);
        } else {
            f.machine(By::Controller, X, NOON, m(4));
            lease(&f);
        }
        // Replayed after the lease that opens the binding, it extends that.
        let last = f.binding(X, NOON).last_strong;
        assert_eq!(last, if lease_first { NOON } else { m(4) });
    }
    let f = office();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.machine(By::Controller, X, NOON, NOON);
    let key = address_key(CUSTOMER, &site, ip(X));
    let state = f
        .rows_of(DAI_IP_STATE, CUSTOMER)
        .into_iter()
        .find(|(stored, _)| **stored == *key)
        .expect("an IP state");
    let order: OrderKey = deserialize(&state.1).unwrap();
    assert_eq!(order.time, NOON);
    assert!(OrderKey::of(&arp(1, X), NOON, &[0xff; 16]) < order);
    assert!(order < OrderKey::of_report(NOON, &[0; 16]));
}

// ---- Which tickets ----

#[test]
fn only_a_preauthenticated_ticket_of_a_machine_attaches_and_extends() {
    let tgt = |preauth_type| DaiHostTicket::Tgt { preauth_type };
    for (ticket, attaches) in [
        (
            Tk {
                kind: tgt(Some(2)),
                ..PC
            },
            true,
        ),
        (
            Tk {
                kind: tgt(Some(-133)),
                ..PC
            },
            true,
        ),
        (
            Tk {
                kind: tgt(Some(0)),
                ..PC
            },
            false,
        ),
        (
            Tk {
                kind: tgt(None),
                ..PC
            },
            false,
        ),
        (
            Tk {
                kind: DaiHostTicket::Service,
                ..PC
            },
            false,
        ),
        // A NetBIOS domain gives no realm, and a user or `$` alone is no machine.
        (
            Tk {
                domain: Some("CORP"),
                ..PC
            },
            false,
        ),
        (Tk { name: "pc1", ..PC }, false),
        (Tk { name: "$", ..PC }, false),
    ] {
        let f = office();
        f.applied(A, &Lease::ack(NOON, X, 2));
        let before = f.binding(X, NOON);
        f.ticket(&ticket.at(m(5)));
        let after = f.binding(X, NOON);
        let device = f.device(f.owner(2));
        // Each moves the last seen time of the device.
        assert_eq!(device.last_seen, Some(m(5)), "{ticket:?}");
        assert_eq!(device.identifiers.len(), 1 + usize::from(attaches));
        assert_eq!(after != before, attaches, "{ticket:?}");
        assert_eq!(f.machine_rows().len(), usize::from(attaches));
        assert_eq!(f.bindings().len(), 1);
    }
}

#[test]
fn the_realms_an_operator_confirmed_play_no_part() {
    let f = office();
    f.update_settings(|update| update.kerberos_preauth_realms.clear());
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.machine(By::Controller, X, m(5), m(5));
    let held = f.identifier(&account_id(ACCOUNT)).unwrap();
    assert_eq!(held.device, Some(f.owner(2)));
    let (_, account) = f.account(ACCOUNT);
    assert_eq!(account.machine_device, held.device);
}

#[test]
fn a_machine_account_attaches_while_host_state_is_off() {
    let f = directory();
    f.host_state(false);
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.machine(By::Controller, X, m(5), m(5));
    let held = f.identifier(&account_id(ACCOUNT)).unwrap();
    assert_eq!(held.device, Some(f.owner(2)));
    assert_eq!(f.binding(X, NOON).last_strong, m(5));
    assert_eq!(f.sids(), BTreeMap::new());
}

#[test]
fn a_mapped_or_known_domain_makes_a_machine_of_a_netbios_name() {
    let f = domain();
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.ticket(&Tk {
        name: "PC1$",
        domain: Some("CORP"),
        rid: Some(1200),
        client: X,
        ..ALICE.at(m(5))
    });
    let held = f.identifier(&account_id("PC1$@CORP.EXAMPLE.COM"));
    assert_eq!(held.unwrap().device, Some(f.owner(2)));
}

#[test]
fn an_account_the_cap_refuses_still_attaches() {
    let f = office();
    let date = date_of(CAPPED).unwrap();
    let key = endpoint_counter_key(CUSTOMER, DaiCounterKind::HostAccountsCreated, date, id(DC));
    let counters = super::super::super::super::super::DAI_COUNTERS;
    f.put(counters, &key, &DC_ACCOUNT_CAP);
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.tickets_at(&[PC.at(m(5))], CAPPED);
    assert_eq!(f.account_list(), Vec::<String>::new());
    assert!(f.identifier(&account_id(ACCOUNT)).is_some());
}

// ---- The rows ----

#[test]
fn sends_of_one_ticket_are_one_row_and_two_controllers_are_two() {
    let f = office();
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.machine(By::Controller, X, m(5), m(5));
    // The second send of the slot has a later last time, after later evidence.
    f.applied(A, &Lease::ack(m(12), X, 2));
    f.machine(By::Controller, X, m(5), m(8));
    f.machine(By::Controller, X, m(5), m(6));
    assert_eq!(f.machine_rows(), [(DC, m(5), m(8))]);
    f.ticket(&Tk {
        endpoint: DC2,
        ..PC.at(m(5))
    });
    let mut rows = f.machine_rows();
    rows.sort_unstable();
    assert_eq!(rows, [(DC, m(5), m(8)), (DC2, m(5), m(5))]);
    let before = f.outcome();
    f.recompute_at(X);
    assert_eq!(f.outcome(), before);
}

#[test]
fn the_rules_on_reports_do_not_concern_the_rows() {
    // A machine account long before a report does not count as one: the ARP that
    // follows is decided by the switch candidate, as without any report.
    let f = office();
    f.machine(By::Controller, X, NOON, NOON);
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let dai = f.dai();
    let address = (CUSTOMER, site.as_str(), ip(X));
    let (first, reports, machines) = dai
        .read(|txn| {
            Ok((
                dai.first_report(txn, address)?,
                dai.report_rows(txn, address)?,
                dai.dc_machine_rows(txn, address)?,
            ))
        })
        .unwrap();
    assert_eq!((first, reports.len(), machines.len()), (None, 0, 1));
    f.reports(m(5));
    let (first, reports) = dai
        .read(|txn| {
            Ok((
                dai.first_report(txn, address)?,
                dai.report_rows(txn, address)?,
            ))
        })
        .unwrap();
    assert_eq!(first, Some(m(5)));
    assert_eq!(reports.len(), 1);
}

// ---- Merges, splits and recomputations ----

#[test]
fn a_merge_and_a_split_keep_the_account_and_the_extended_binding() {
    let f = office();
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.machine(By::Controller, X, m(8), m(8));
    f.applied(A, &Lease::ack(NOON, "10.0.0.5", 3));
    let extended = f.binding(X, NOON);
    assert_eq!(extended.last_strong, m(8));
    let (kept, other) = (f.owner(3), f.owner(2));
    f.dai()
        .merge_devices(
            CUSTOMER,
            kept,
            &[other],
            &DaiDeviceContextEdit::default(),
            &m(20),
        )
        .unwrap();
    let check = |f: &Fixture, device| {
        f.recompute_at(X);
        let row = f.binding(X, NOON);
        assert_eq!((row.device, row.last_strong), (device, m(8)));
        let held = f.identifier(&account_id(ACCOUNT)).unwrap();
        assert_eq!(held.device, Some(device));
        assert_eq!(f.account(ACCOUNT).1.machine_device, Some(device));
    };
    check(&f, kept);
    // Split again, with the account.
    let ids = [mac_id(2), account_id(ACCOUNT)].map(|id| (&id).into());
    let new = f.dai().split_device(CUSTOMER, kept, &ids, &m(30)).unwrap();
    check(&f, new);
    // Late evidence before the machine account.
    f.applied(A, &Lease::ack(m(4), X, 2));
    check(&f, new);
}

#[test]
fn a_ticket_racing_a_merge_is_applied_to_the_survivor() {
    for merge_first in [true, false] {
        let f = office();
        f.applied(A, &Lease::ack(NOON, X, 2));
        f.applied(A, &Lease::ack(NOON, "10.0.0.5", 3));
        let (kept, other) = (f.owner(3), f.owner(2));
        let merge = move |dai: &Dai<'_>| {
            dai.merge_devices(
                CUSTOMER,
                kept,
                &[other],
                &DaiDeviceContextEdit::default(),
                &m(20),
            )
            .unwrap();
        };
        let ticket = PC.at(m(8));
        send_in(&f.dai(), &[ticket], 1, m(8));
        if merge_first {
            set_before_commit_hook(Box::new(move |db| merge(&open_dai(db))));
            f.apply_dc_log(m(8));
        } else {
            f.apply_dc_log(m(8));
            merge(&f.dai());
        }
        let held = f.identifier(&account_id(ACCOUNT)).unwrap();
        assert_eq!(held.device, Some(kept));
        let row = f.binding(X, NOON);
        assert_eq!((row.device, row.last_strong), (kept, m(8)));
        assert_eq!(f.held_values(kept).len(), 3);
        let (_, account) = f.account(ACCOUNT);
        assert_eq!(account.machine_device, Some(kept));
    }
}

#[test]
fn an_address_without_a_state_still_replays_a_machine_account() {
    let f = office();
    f.applied(A, &Lease::ack(NOON, X, 2));
    f.machine(By::Controller, X, m(8), m(8));
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let state = f.db().cf_handle(DAI_IP_STATE).unwrap();
    f.db()
        .delete_cf(state, address_key(CUSTOMER, &site, ip(X)))
        .unwrap();
    // It is late to the machine account, and the binding is derived again.
    f.applied(A, &Lease::ack(m(5), X, 2));
    assert_eq!(f.binding(X, NOON).last_strong, m(8));
}

#[test]
fn retention_keeps_what_a_recomputation_may_replay() {
    let f = office();
    let lease = Lease {
        secs: Some(200 * 86_400),
        ..Lease::ack(NOON, X, 2)
    };
    f.applied(A, &lease);
    f.machine(By::Controller, X, m(8), m(8));
    f.machine(By::Controller, "10.0.0.9", m(8), m(8));
    assert_eq!(f.machine_rows().len(), 2);
    f.retention(m(8) + 180 * DAY);
    assert_eq!(f.machine_rows().len(), 2);
    // Without a binding there is nothing to replay it for.
    f.retention(m(8) + 180 * DAY + 1);
    assert_eq!(f.machine_rows().len(), 1);
}
