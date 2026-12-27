//! The content a whole run leaves, compared with what the one call that
//! applied every rule left before a run was made in steps.

use std::fmt::Write as _;

use review_protocol::types::{
    DaiHostLogonWay, DaiHostObservationBody, DaiHostOsFamily, DaiHostSession, HostAccountName,
};

use super::super::super::super::{
    account::name_key,
    account_sid::AccountSid,
    endpoint::{
        DaiAuditPolicyState, DaiEndpointHardware, DaiVdiState, EndpointRow, ReportRow, endpoint_key,
    },
    host::ObservationRow as HostObservationRow,
    host_evidence::{HostEvidenceBody, HostEvidenceRow},
    host_mac::{Adapter, HostMacRow, host_mac_key},
    logon_session::{SessionRow, session_key},
    observation::decode_observation_key,
    privileged_member::{MemberRow, Removal, Teller},
    watched_time::record_gap_key,
};
use super::*;

/// What a whole run at [`NOON`] changes in the store [`every_row`] fills, as
/// [`changes`] writes it: the content that the code before a run was made in
/// steps left.
///
/// A row it does not list stays as it was. If the stored form of a row changes,
/// the values here follow it, and nothing else.
pub(super) const EXPECTED: &str = include_str!("whole_run.txt");

/// The first day of the history of [`CUSTOMER`].
const HISTORY: i64 = NOON - 90 * DAY;

/// Returns an observation row of `customer` of the slot starting at `slot`,
/// which a run at [`NOON`] folds into its [`summary`] if it is old.
pub(super) fn observation(
    (sensor, kind): (&str, Kind),
    slot: i64,
    n: u8,
    channel: Option<&DaiChannel>,
    customer: u32,
) -> Stored {
    let body = dns(&format!("host{n}"), "10.1.0.1");
    let hash = identifier_hash(&body).unwrap();
    let row = ObservationRow {
        customer_id: customer,
        site: "site".to_string(),
        body,
        first_seen: slot + i64::from(n),
        last_seen: slot + MINUTE,
        count: 1,
    };
    (
        tables::DAI_OBSERVATIONS,
        observation_key(sensor, kind, slot, &hash, channel),
        serialize(&row).unwrap(),
    )
}

/// Returns the summary row of `customer` last seen at `time` that the
/// [`observation`] of the same `n` is folded into.
pub(super) fn summary(
    (sensor, kind): (&str, Kind),
    time: i64,
    n: u8,
    channel: Option<&DaiChannel>,
    customer: u32,
) -> Stored {
    let row = SeenRow {
        customer_id: customer,
        ..seen_row(n, time)
    };
    let hash = identifier_hash(&row.body).unwrap();
    (
        tables::DAI_OBSERVATION_SUMMARIES,
        summary_key(sensor, kind, &hash, channel),
        serialize(&row).unwrap(),
    )
}

/// Returns the rows of `dai cursors` that the sensors and kinds of the
/// observations in `rows` have.
pub(super) fn cursors_of(rows: &[Stored]) -> Vec<Stored> {
    let pairs: BTreeSet<Vec<u8>> = rows
        .iter()
        .filter(|(family, ..)| *family == tables::DAI_OBSERVATIONS)
        .map(|(_, key, _)| {
            let (sensor, kind, ..) = decode_observation_key(key).unwrap();
            pair_key(&sensor, kind)
        })
        .collect();
    let row = serialize(&CursorRow::at(NOON).unwrap()).unwrap();
    pairs
        .into_iter()
        .map(|key| (tables::DAI_CURSORS, key, row.clone()))
        .collect()
}

/// Returns observations around the age at which they are folded, of sensors
/// whose names are prefixes of each other, of the first and the last kind, and
/// with and without a channel, and summaries that they meet.
fn observation_rows() -> Vec<Stored> {
    let limit = NOON - 7 * DAY;
    let slot = 5 * MINUTE;
    let tagged = DaiChannel {
        input_port: "p".to_string(),
        channel_vlan: Some(0),
    };
    let untagged = DaiChannel {
        channel_vlan: None,
        ..tagged.clone()
    };
    let longer = format!("{A}2");
    let mut rows = Vec::new();
    // No node names the first two and the fourth.
    for sensor in ["", "piglet", A, &longer, D, SHARED] {
        for kind in [Kind::DhcpLease, Kind::DnsName, Kind::NeighborDiscovery] {
            for channel in [None, Some(&untagged), Some(&tagged)] {
                for (n, start) in [
                    (1, limit - 3 * DAY),
                    (1, limit - slot),
                    (2, limit - slot),
                    (1, limit),
                    (1, limit + slot),
                ] {
                    rows.push(observation((sensor, kind), start, n, channel, CUSTOMER));
                }
            }
        }
    }
    let pair = (B, Kind::DnsName);
    let old = limit - slot;
    // Only old ones, and one that was not old before.
    rows.push(observation(pair, old, 1, None, CUSTOMER));
    rows.push(observation((B, Kind::DhcpLease), limit, 1, None, CUSTOMER));
    // Summaries: of the same customer, wider; of another one; and of the
    // customer the sensor has now, met by an observation of an earlier one.
    rows.push(summary(pair, old - DAY, 1, None, CUSTOMER));
    rows.push(observation(pair, old, 2, None, CUSTOMER));
    rows.push(summary(pair, old - DAY, 2, None, OTHER));
    rows.push(observation(pair, old, 3, None, OTHER));
    rows.push(summary(pair, old - DAY, 3, None, CUSTOMER));
    // An observation whose summary is itself expired.
    rows.push(observation(pair, HISTORY - 10 * DAY, 4, None, CUSTOMER));
    rows.extend(cursors_of(&rows));
    rows
}

/// Returns a row of [`CUSTOMER`] of each table that neither [`customer_rows`],
/// [`short_lived_rows`] nor [`dated_rows`] has, each `past` beyond the age, or
/// the date, up to which it is kept. Rows of different `n` share no key.
#[allow(clippy::too_many_lines)] // One row per table.
fn further_rows(n: u8, past: i64) -> Vec<Stored> {
    let id = |part| uuid(CUSTOMER, n, part);
    let key = || KeyWriter::default().u32(CUSTOMER);
    let addr = ip(&format!("10.3.0.{n}"));
    let name = format!("NAME{n}");
    let mac = format!("02:00:00:00:02:{n:02x}");
    let history = HISTORY - past;
    let hash = [n; 16];
    let days = i32::try_from(past).unwrap();
    let today = date_of(NOON).unwrap();
    let net: ipnet::IpNet = format!("10.3.{n}.0/24").parse().unwrap();
    let aged = |age: i64| NOON - age - past;
    let snapshot = key().uuid(id(1)).byte(0).i64(NOON).finish();
    let session = SessionRow {
        account: id(2),
        system: DaiHostOsFamily::Windows,
        way: DaiHostLogonWay::Console,
        number: DaiHostSession::Windows { logon_id: 1 },
        linked: None,
        second: None,
        remote_ip: None,
        remote_subject: None,
        counted_on: None,
        end: None,
    };
    let member = |removed| MemberRow {
        first_seen: 0,
        added: Some(0),
        actor: None,
        removed,
        brought_by: Some(Teller::Table),
    };
    let nothing = serialize(&()).unwrap();
    vec![
        // The history period.
        (
            tables::DAI_HOST_GAPS,
            key().i64(history - HOUR).finish(),
            serialize(&(history, crate::DaiHostGapCause::Dropped)).unwrap(),
        ),
        (
            tables::DAI_DOMAINS,
            name_key(CUSTOMER, &name),
            serialize(&(&name, history)).unwrap(),
        ),
        (
            tables::DAI_HOST_MACS,
            host_mac_key(CUSTOMER, &mac, id(1)),
            serialize(&HostMacRow {
                first: 0,
                last: history,
                adapter: Adapter::Ethernet,
            })
            .unwrap(),
        ),
        (
            tables::DAI_DUID_DEVICES,
            [customer_key(CUSTOMER), vec![n]].concat(),
            serialize(&(id(1), false, history)).unwrap(),
        ),
        (
            tables::DAI_HOST_EVIDENCE,
            key()
                .str("report")
                .ip(addr)
                .i64(history - HOUR)
                .dai_kind(Kind::EndpointReport)
                .hash(&hash)
                .finish(),
            serialize(&HostEvidenceRow {
                last: history,
                body: HostEvidenceBody::EndpointReport {
                    endpoint: id(1),
                    confirmed: true,
                    end: None,
                    extends_after: None,
                },
            })
            .unwrap(),
        ),
        (
            tables::DAI_ACTIVE_ANSWERS,
            key().str("site").ip(addr).byte(1).i64(history).finish(),
            // An answer without a name.
            serialize(&(1_u32, history)).unwrap(),
        ),
        (
            tables::DAI_ACTIVE_QUERY_IPS,
            key().str("site").ip(addr).finish(),
            serialize(&(history, false, [1_u32; 4])).unwrap(),
        ),
        (
            tables::DAI_HOST_PORT_ALERTS,
            key().uuid(id(1)).byte(6).u16(80).i64(history).finish(),
            nothing.clone(),
        ),
        (
            tables::DAI_ACCOUNT_CHANGES,
            key().uuid(id(6)).i64(history).u32(0).finish(),
            nothing.clone(),
        ),
        (
            tables::DAI_ACCOUNT_SIDS,
            name_key(CUSTOMER, &name),
            serialize(&AccountSid {
                account: id(6),
                seen: history,
            })
            .unwrap(),
        ),
        (
            tables::DAI_LOGON_SESSIONS,
            session_key(CUSTOMER, id(1), history, &hash),
            serialize(&session).unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_SESSIONS,
            key()
                .uuid(session.account)
                .i64(history)
                .uuid(id(1))
                .hash(&hash)
                .finish(),
            nothing.clone(),
        ),
        (
            tables::DAI_NDP_EXCLUSIONS,
            key().str("site").str(&mac).i64(history - HOUR).finish(),
            // The earliest and the latest time.
            serialize(&(history - HOUR, history)).unwrap(),
        ),
        // The other periods.
        (
            tables::DAI_RECORD_GAPS,
            record_gap_key(&format!("sensor{n}"), 0),
            serialize(&aged(365 * DAY)).unwrap(),
        ),
        (
            tables::DAI_NDP_MACS,
            arp_mac_key(CUSTOMER, "site", &mac, None),
            serialize(&ArpMacRow::from([(ip(&format!("fd00::{n}")), aged(DAY))])).unwrap(),
        ),
        (
            tables::DAI_HOST_SNAPSHOTS,
            snapshot.clone(),
            serialize(&(
                "host",
                "content",
                false,
                2_u32,
                BTreeSet::from([0_u32]),
                aged(10 * MINUTE),
            ))
            .unwrap(),
        ),
        (
            tables::DAI_HOST_SNAPSHOT_PARTS,
            part_key(&snapshot, 0),
            nothing.clone(),
        ),
        (
            tables::DAI_UNKNOWN_SITE_ADDRESSES,
            key().ip(addr).finish(),
            serialize(&aged(DAY)).unwrap(),
        ),
        (
            tables::DAI_HOST_RANGES,
            key().date(today - 14 - days).byte(1).ip_net(net).finish(),
            nothing.clone(),
        ),
        (
            tables::DAI_ENDPOINT_ADDRESSES,
            key().uuid(id(1)).ip(addr).i64(0).finish(),
            serialize(&aged(30 * DAY)).unwrap(),
        ),
        (
            tables::DAI_LATE_DHCPV6_REPLIES,
            key().ip(addr).finish(),
            serialize(&(aged(30 * DAY), 1_u64)).unwrap(),
        ),
        (
            tables::DAI_DUID_SIGHTINGS,
            // A device a lease was decided for by a link.
            key()
                .bytes(&[n])
                .uuid(id(1))
                .byte(0)
                .byte(0)
                .byte(0)
                .str("site")
                .ip(addr)
                .u32(1)
                .i64(0)
                .finish(),
            serialize(&(aged(30 * DAY), None::<i64>)).unwrap(),
        ),
        (
            tables::DAI_PRIVILEGED_MEMBERS,
            key().str("DOMAIN").str("GROUP").str(&name).finish(),
            serialize(&member(Some(Removal {
                time: aged(30 * DAY),
                by: Teller::Event,
            })))
            .unwrap(),
        ),
        (
            tables::DAI_IP_OS_FAMILIES,
            key()
                .str("site")
                .ip(addr)
                .finish()
                .into_iter()
                .chain((i64::from(today) - 7 - past).to_be_bytes())
                .collect(),
            nothing.clone(),
        ),
        (
            tables::DAI_SHARED_IP_CANDIDATES,
            address_key(CUSTOMER, "open", addr),
            serialize(&(
                i64::from(today) - 30 - past,
                i64::from(today) - 30 - past,
                BTreeSet::<crate::DaiOsFamily>::new(),
                crate::DaiSharedIpCandidateState::Open,
                None::<i64>,
            ))
            .unwrap(),
        ),
        (
            tables::DAI_SHARED_IP_CANDIDATES,
            address_key(CUSTOMER, "dismissed", addr),
            serialize(&(
                0_i64,
                0_i64,
                BTreeSet::<crate::DaiOsFamily>::new(),
                crate::DaiSharedIpCandidateState::Dismissed,
                Some(aged(365 * DAY)),
            ))
            .unwrap(),
        ),
        (
            tables::DAI_DUPLICATE_CANDIDATES,
            key().uuid(id(1)).uuid(id(2)).finish(),
            serialize(&(
                BTreeSet::<crate::DaiDuplicateEvidence>::new(),
                0_i64,
                crate::DaiDuplicateCandidateState::Dismissed,
                Some(aged(365 * DAY)),
            ))
            .unwrap(),
        ),
        (
            tables::DAI_COVERAGE_DAILY,
            daily_key(CUSTOMER, today - 29 - days, "site"),
            serialize(&DaiCoverageCounts::default()).unwrap(),
        ),
        (
            tables::DAI_COUNTERS,
            counter_key(
                CUSTOMER,
                DaiCounterKind::FilteredAtReceipt.number(),
                today - 30 - days,
            ),
            serialize(&1_u64).unwrap(),
        ),
        (
            tables::DAI_COUNTERS,
            [
                counter_key(
                    CUSTOMER,
                    DaiCounterKind::HostAccountsCreated.number(),
                    today - days,
                ),
                id(1).as_bytes().to_vec(),
            ]
            .concat(),
            serialize(&1_u64).unwrap(),
        ),
        (
            tables::DAI_HOST_OBSERVATIONS,
            // One that was applied.
            key()
                .byte(2)
                .dai_kind(Kind::LinuxLogon)
                .uuid(id(1))
                .i64(0)
                .hash(&hash)
                .u64(1)
                .finish(),
            serialize(&HostObservationRow {
                body: DaiHostObservationBody::Sudo {
                    account: HostAccountName {
                        name: "user".to_string(),
                        domain: None,
                        sid: None,
                    },
                    target: "root".to_string(),
                },
                first_seen: 0,
                last_seen: 0,
                count: 1,
                received_at: aged(7 * DAY),
                waiting_since: None,
            })
            .unwrap(),
        ),
        // Pairs with a device that does not exist go at any age.
        (
            tables::DAI_MERGE_QUEUE,
            key().uuid(id(7)).uuid(id(8)).finish(),
            nothing.clone(),
        ),
        (
            tables::DAI_MERGE_BLOCKS,
            key().uuid(id(7)).uuid(id(8)).finish(),
            nothing,
        ),
        // A name of the account that `customer_rows` stores with this `n`.
        (
            tables::DAI_ACCOUNT_NAMES,
            name_key(CUSTOMER, &format!("ACCOUNT{n}")),
            serialize(&id(5)).unwrap(),
        ),
        (
            tables::DAI_ACCOUNT_BARE_NAMES,
            name_key(CUSTOMER, &format!("ACCOUNT{n}")),
            serialize(&vec![id(5)]).unwrap(),
        ),
    ]
}

/// Stores a VDI endpoint of [`CUSTOMER`] whose latest report was received at
/// `received`, on a device of its own, a copy of that of [`named_device`], where
/// an operator placed it.
pub(super) fn store_vdi(f: &Fixture, n: u8, received: i64) {
    let first = device_key(CUSTOMER, uuid(CUSTOMER, 0, 9));
    let endpoint = uuid(CUSTOMER, n, 1);
    let holder = uuid(CUSTOMER, n, 9);
    let device = DeviceRow {
        identifiers: vec![Identifier::endpoint(endpoint), mac_id(n)],
        names: Vec::new(),
        dhcp_server_seen: None,
        last_seen: Some(NOON),
        ..row(f, tables::DAI_DEVICES, &first)
    };
    f.put(tables::DAI_DEVICES, &device_key(CUSTOMER, holder), &device);
    for id in &device.identifiers {
        let owned = IdentifierRow {
            device: Some(holder),
            last_confirmed: NOON,
            earlier_owners: Vec::new(),
        };
        let key = identifier_key(CUSTOMER, id);
        f.put(tables::DAI_DEVICE_IDENTIFIERS, &key, &owned);
    }
    let key = endpoint_key(CUSTOMER, endpoint);
    f.put(
        tables::DAI_ENDPOINTS,
        &key,
        &EndpointRow {
            vdi: DaiVdiState::Yes,
            placed_by_operator: true,
            ..EndpointRow::default()
        },
    );
    f.put(
        tables::DAI_ENDPOINT_REPORTS,
        &key,
        &ReportRow {
            received_at: received,
            first_received_at: received,
            hardware: DaiEndpointHardware {
                machine_id_hash: [n; 32],
                smbios_uuid: None,
                smbios_serial: None,
            },
            audit_policy: DaiAuditPolicyState::Applied,
            os_family: DaiHostOsFamily::Windows,
        },
    );
}

/// Returns whether the endpoint that [`store_vdi`] stored with `n` is on its
/// device, and whether it is still placed there by the operator.
pub(super) fn vdi_state(f: &Fixture, n: u8) -> (bool, bool) {
    let endpoint = uuid(CUSTOMER, n, 1);
    let id = identifier_key(CUSTOMER, &Identifier::endpoint(endpoint));
    let held: IdentifierRow = row(f, tables::DAI_DEVICE_IDENTIFIERS, &id);
    let key = endpoint_key(CUSTOMER, endpoint);
    let stored: EndpointRow = row(f, tables::DAI_ENDPOINTS, &key);
    (held.device.is_some(), stored.placed_by_operator)
}

/// Stores the devices, and what refers to them, that a run changes rather than
/// deletes: names, earlier owners, a DHCP server flag and an activity that
/// expire, a binding and account products whose end is estimated, and a VDI
/// endpoint that is taken off its device.
#[allow(clippy::too_many_lines)] // One device after the other.
fn store_devices(f: &Fixture) {
    let (first, identifier) = named_device(f, CUSTOMER, [HISTORY - 1, HISTORY]);
    let mut device: DeviceRow = row(f, tables::DAI_DEVICES, &first);
    let owned: IdentifierRow = row(f, tables::DAI_DEVICE_IDENTIFIERS, &identifier);
    device.dhcp_server_seen = Some(HISTORY - 1);
    f.put(tables::DAI_DEVICES, &first, &device);

    // A device not seen for 90 days, and one seen just within them.
    device.names.clear();
    device.dhcp_server_seen = None;
    for (n, seen) in [(30_u8, HISTORY - 1), (31, HISTORY)] {
        let id = mac_id(n);
        let holder = uuid(CUSTOMER, n, 9);
        device.identifiers = vec![id.clone()];
        device.last_seen = Some(seen);
        f.put(tables::DAI_DEVICES, &device_key(CUSTOMER, holder), &device);
        let owned = IdentifierRow {
            device: Some(holder),
            earlier_owners: Vec::new(),
            ..owned.clone()
        };
        f.put(
            tables::DAI_DEVICE_IDENTIFIERS,
            &identifier_key(CUSTOMER, &id),
            &owned,
        );
    }

    // Two VDI endpoints, one with a report from before the history.
    store_vdi(f, 40, HISTORY - 1);
    store_vdi(f, 41, HISTORY);

    // Open products of the first device, one of which has run out.
    for (n, last) in [(50_u8, NOON - HOUR - 1), (51, NOON - HOUR + 1)] {
        let addr = ip(&format!("10.4.0.{n}"));
        let holder = uuid(CUSTOMER, 0, 9);
        let start = NOON - DAY;
        // The account of the account product.
        let mut accounts = customer_rows(CUSTOMER, n, NOON, 0);
        accounts.retain(|(family, ..)| *family == tables::DAI_ACCOUNTS);
        f.store_rows(&accounts);
        f.put(
            tables::DAI_BINDINGS,
            &binding_key(CUSTOMER, "open", addr, start),
            &BindingRow {
                end: None,
                device: holder,
                evidence_kind: 1,
                evidence_identifier: mac_id(n),
                server_id: None,
                last_strong: last,
                inactivity: HOUR,
                end_estimated: false,
                exclusion_close: false,
                lease_end: None,
                dhcpv6_client: None,
                tentative: false,
                device_by_ndp: false,
                endpoint: None,
                shared_mac: false,
            },
        );
        f.put(
            tables::DAI_DEVICE_BINDINGS,
            &device_binding_key(CUSTOMER, holder, "open", addr, start),
            &(),
        );
        f.put(
            tables::DAI_ACCOUNT_BINDINGS,
            &binding_key(CUSTOMER, "open", addr, start),
            &RadiusAccountRow {
                end: None,
                account: uuid(CUSTOMER, n, 5),
                end_estimated: false,
                session: Vec::new(),
                last,
                inactivity: HOUR,
                device: Some(holder),
                mac: None,
                endpoint: None,
                nas_id: String::new(),
                nas_port: 1,
                nas_port_id: String::new(),
            },
        );
    }
}

/// Returns a store with rows of every kind that retention deletes or changes,
/// at [`NOON`], on both sides of every age.
pub(super) fn every_row() -> Fixture {
    let f = periods();
    let date = date_of(NOON).unwrap();
    let hour = NOON.div_euclid(HOUR) * HOUR;
    for (customer, days) in PERIODS {
        let start = NOON - days * DAY;
        let day = date_of(start).unwrap();
        f.store_rows(&customer_rows(customer, 1, start, day));
        f.store_rows(&customer_rows(customer, 2, start - 1, day - 1));
        // The conflicts have a random id.
        for (n, time) in [(1, start), (2, start - 1)] {
            let id = Identifier::mac(&format!("02:00:00:00:01:{n:02x}"));
            f.put(
                tables::DAI_CONFLICTS,
                &identifier_key(customer, &id),
                &ConflictRow {
                    id: uuid(customer, n, 10),
                    ..conflict_row(&[uuid(customer, n, 2), uuid(customer, n, 3)], time, time)
                },
            );
        }
    }
    for (n, past) in [(1, 0), (2, 1)] {
        let ages = ShortAges {
            send: DAY + past,
            netbios: 70 * MINUTE + past,
            arp_count: DAY + past,
            arp_candidate: HOUR + past,
        };
        f.store_rows(&short_lived_rows(n, ages));
        f.store_rows(&further_rows(n, past));
    }
    f.store_rows(&dated_rows(date - 30, hour));
    f.store_rows(&dated_rows(date - 31, hour - HOUR));
    for (sensor, days) in [(A, 90), (D, 180), (E, 365), (SHARED, 180), (GONE, 180)] {
        f.store_rows(&[summary_row(sensor, 101, NOON - days * DAY)]);
        f.store_rows(&[summary_row(sensor, 102, NOON - days * DAY - 1)]);
    }
    f.store_rows(&observation_rows());
    store_devices(&f);

    // Pending observations of 30 days, of a sensor with a resolver point.
    let limit = NOON - 30 * DAY;
    for (name, slot) in [("recent", limit), ("old", limit - 5 * MINUTE)] {
        f.enqueue(A, &dns(name, "10.0.0.3"), slot, slot);
    }
    f.put(
        tables::DAI_RESOLVER_POINTS,
        &resolver_point_key(A),
        &Some(limit - 5 * MINUTE),
    );
    // Re-extract marks of 30 days.
    f.put(
        tables::DAI_CURSORS,
        &pair_key(A, Kind::DnsName),
        &CursorRow {
            marks: BTreeMap::from([(limit - 1, 1), (limit, 2)]),
            ..CursorRow::at(NOON).unwrap()
        },
    );
    f
}

/// Every row of every table of device identification, by table and key.
pub(super) type Content = BTreeMap<(&'static str, Box<[u8]>), Box<[u8]>>;

pub(super) fn content(f: &Fixture) -> Content {
    let families = tables::MAP_NAMES
        .into_iter()
        .filter(|family| family.starts_with("dai "));
    families
        .flat_map(|family| {
            f.rows(family)
                .into_iter()
                .map(move |(key, value)| ((family, key), value))
        })
        .collect()
}

/// Writes what differs in `after` from `before`, a line for each row: `-` for
/// one that is gone, `+` for a new one and `~` for one with another value.
pub(super) fn changes(before: &Content, after: &Content) -> String {
    let mut text = String::new();
    let rows: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    for row @ (family, key) in rows {
        let key = key.escape_ascii();
        match (before.get(row), after.get(row)) {
            (Some(_), None) => writeln!(text, "- {family}: \"{key}\""),
            (old, Some(new)) if old != Some(new) => {
                let sign = if old.is_some() { '~' } else { '+' };
                let value = new.escape_ascii();
                writeln!(text, "{sign} {family}: \"{key}\" = \"{value}\"")
            }
            _ => Ok(()),
        }
        .unwrap();
    }
    text
}

#[test]
fn a_whole_run_leaves_what_one_call_left() {
    for limits in [StepLimits::default(), ONE] {
        let f = every_row();
        let before = content(&f);
        finish(&f, &mut DaiRetentionRun::with_limits(NOON, limits));
        assert_eq!(changes(&before, &content(&f)), EXPECTED, "{limits:?}");
    }
}
