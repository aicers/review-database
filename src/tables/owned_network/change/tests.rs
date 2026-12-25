use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use super::*;
use crate::{
    HostNetworkGroup, OwnedNetworkSet, OwnedNetworkTable, ReplaceOutcome, Store,
    event::NetworkType::{self, Extranet, Gateway, Intranet},
    tables::owned_network::tests::{
        decided_internal, ip, network, owned, random_set, range, range_network, set_of,
        setup_store, v4_entries,
    },
    test::{DbGuard, acquire_db_permit, corrupt_new_sst, sst_files},
};

const CUSTOMER: u32 = 7;

/// A store whose networks are written at times the test gives, in days after
/// [`day`]`(0)`.
struct Fixture {
    _permit: DbGuard<'static>,
    store: Arc<Store>,
}

fn setup() -> Fixture {
    let (permit, store) = setup_store();
    Fixture {
        _permit: permit,
        store,
    }
}

/// 2026-01-01T00:00:00Z plus `days` days.
fn day(days: i64) -> Timestamp {
    let start: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    start
        .checked_add(SignedDuration::from_hours(days * 24))
        .unwrap()
}

fn nanosecond() -> SignedDuration {
    SignedDuration::from_nanos(1)
}

fn all_time() -> Range<Timestamp> {
    Timestamp::MIN..Timestamp::MAX
}

impl Fixture {
    fn table(&self) -> OwnedNetworkTable<'_> {
        self.store.customer_networks_map()
    }

    /// Replaces the networks of `customer_id` on the day `on`, at the revision
    /// stored for them.
    fn save_of(&self, customer_id: u32, on: i64, networks: &[OwnedNetwork]) {
        let table = self.table();
        let revision = table
            .get(customer_id)
            .unwrap()
            .map_or(0, |set| set.revision);
        let outcome = table
            .replace_with_clock(customer_id, revision, networks.to_vec(), || day(on))
            .unwrap();
        assert!(matches!(outcome, ReplaceOutcome::Written { .. }));
        let stored = table.get(customer_id).unwrap().unwrap();
        assert_eq!(
            (stored.updated_at, &stored.networks[..]),
            (day(on), networks)
        );
    }

    fn save(&self, on: i64, networks: &[OwnedNetwork]) {
        self.save_of(CUSTOMER, on, networks);
    }

    /// Returns every row of the table: the customer, the name and the times.
    fn rows(&self) -> Vec<(u32, String, Vec<Timestamp>)> {
        let map = &self.table().changes.map;
        map.db
            .iterator_cf(map.cf, IteratorMode::Start)
            .map(|row| {
                let (key, value) = row.unwrap();
                let (customer, name) = key.split_at(CUSTOMER_LEN);
                let times = decode(0, &value).unwrap();
                assert_ne!(times, [] as [i64; 0]);
                (
                    u32::from_be_bytes(customer.try_into().unwrap()),
                    String::from_utf8(name.to_vec()).unwrap(),
                    times
                        .into_iter()
                        .map(|time| from_i64_nanos(time).unwrap())
                        .collect(),
                )
            })
            .collect()
    }

    /// Checks that the table holds exactly `expected`, names of [`CUSTOMER`]
    /// with their times in days.
    #[track_caller]
    fn assert_times(&self, expected: &[(&str, &[i64])]) {
        let expected: Vec<_> = expected
            .iter()
            .map(|(name, days)| {
                let times = days.iter().map(|days| day(*days)).collect();
                (CUSTOMER, (*name).to_string(), times)
            })
            .collect();
        assert_eq!(self.rows(), expected);
    }
}

fn office(network_type: NetworkType) -> OwnedNetwork {
    network("office", network_type, "10.0.0.0/8")
}

#[test]
fn a_row_is_the_customer_and_the_name_and_its_times() {
    let f = setup();
    f.save_of(0x0102_0304, 0, &[office(Intranet)]);
    f.save_of(0x0102_0304, 1, &[]);
    let map = &f.table().changes.map;
    let rows: Vec<_> = map
        .db
        .iterator_cf(map.cf, IteratorMode::Start)
        .map(|row| row.unwrap())
        .map(|(key, value)| (key.to_vec(), value.to_vec()))
        .collect();
    // One time, 2026-01-02T00:00:00Z, zigzag encoded after the marker of eight
    // bytes.
    let nanos = 1_767_312_000_000_000_000_u64;
    let value = [&[1, 253][..], &(nanos * 2).to_le_bytes()].concat();
    assert_eq!(rows, [(b"\x01\x02\x03\x04office".to_vec(), value)]);
}

#[test]
fn a_wider_and_a_narrower_range_are_changes() {
    let f = setup();
    f.save(0, &[network("office", Intranet, "10.0.0.0/16")]);
    f.assert_times(&[]);
    f.save(1, &[network("office", Intranet, "10.0.0.0/8")]);
    f.assert_times(&[("office", &[1])]);
    f.save(2, &[network("office", Intranet, "10.0.0.0/24")]);
    f.assert_times(&[("office", &[1, 2])]);
}

#[test]
fn an_extranet_network_inside_changes_the_network_around_it() {
    let f = setup();
    let lab = network("lab", Intranet, "192.168.0.0/24");
    let partner = network("partner", Extranet, "10.200.0.0/16");
    f.save(0, &[office(Intranet), lab.clone()]);
    f.save(1, &[office(Intranet), lab.clone(), partner]);
    f.assert_times(&[("office", &[1])]);
    f.save(2, &[office(Intranet), lab]);
    f.assert_times(&[("office", &[1, 2])]);
}

#[test]
fn a_deleted_network_has_a_change_and_one_registered_again_another() {
    let f = setup();
    let lab = network("lab", Intranet, "192.168.0.0/24");
    f.save(0, &[office(Intranet), lab.clone()]);
    f.save(1, std::slice::from_ref(&lab));
    f.assert_times(&[("office", &[1])]);
    f.save(2, &[office(Intranet), lab]);
    f.assert_times(&[("office", &[1, 2])]);
}

#[test]
fn an_intranet_network_that_becomes_extranet_loses_its_addresses() {
    let f = setup();
    f.save(0, &[office(Intranet)]);
    f.save(1, &[office(Extranet)]);
    f.assert_times(&[("office", &[1])]);
    // It has a time now, so having addresses again is a change.
    f.save(2, &[office(Gateway)]);
    f.assert_times(&[("office", &[1, 2])]);
}

#[test]
fn a_removed_row_changes_every_network_with_addresses() {
    let f = setup();
    let networks = [
        office(Intranet),
        network("edge", Gateway, "192.168.0.0/24"),
        network("partner", Extranet, "172.16.0.0/12"),
        owned("empty", Intranet, HostNetworkGroup::default()),
    ];
    f.save(0, &networks);
    assert!(f.table().remove_with_clock(CUSTOMER, || day(1)).unwrap());
    assert_eq!(f.table().get(CUSTOMER).unwrap(), None);
    f.assert_times(&[("edge", &[1]), ("office", &[1])]);
    f.save(2, &networks);
    f.assert_times(&[("edge", &[1, 2]), ("office", &[1, 2])]);
}

#[test]
fn removing_a_missing_row_changes_nothing() {
    let f = setup();
    assert!(!f.table().remove(CUSTOMER).unwrap());
    f.save(0, &[office(Intranet)]);
    assert!(f.table().remove_with_clock(CUSTOMER, || day(1)).unwrap());
    // The time is old by then, but nothing is written.
    assert!(!f.table().remove_with_clock(CUSTOMER, || day(500)).unwrap());
    f.assert_times(&[("office", &[1])]);
}

/// Only this call can clear a row that cannot be decoded, so it must not fail.
#[test]
fn a_row_that_cannot_be_decoded_is_removed_without_a_change() {
    let f = setup();
    let table = f.table();
    table.map.put(&CUSTOMER.to_be_bytes(), b"\xff").unwrap();
    assert!(table.replace(CUSTOMER, 1, Vec::new()).is_err());
    assert!(table.remove(CUSTOMER).unwrap());
    assert_eq!(table.get(CUSTOMER).unwrap(), None);
    f.assert_times(&[]);
}

/// A write that cannot read the times stores neither the networks nor a time,
/// and deleting the times, which does not read them, makes writes work again.
#[test]
fn a_time_that_cannot_be_decoded_fails_the_whole_write() {
    let f = setup();
    let table = f.table();
    f.save(0, &[office(Intranet)]);
    let stored = table.get(CUSTOMER).unwrap();
    // Of a name the writes do not touch.
    let lab = key(CUSTOMER, "lab");
    table.changes.map.put(&lab, b"\xff").unwrap();

    assert!(table.replace(CUSTOMER, 1, Vec::new()).is_err());
    assert!(table.remove(CUSTOMER).is_err());
    assert!(table.last_change(CUSTOMER, "lab", all_time()).is_err());
    assert_eq!(table.get(CUSTOMER).unwrap(), stored);
    let office_change = table.last_change(CUSTOMER, "office", all_time());
    assert_eq!(office_change.unwrap(), None);

    table.forget_changes(CUSTOMER).unwrap();
    f.assert_times(&[]);
    f.save(1, &[]);
    f.assert_times(&[("office", &[1])]);
}

/// A row that the database fails to read is an error, not a network that never
/// changed, and nothing is written or deleted without it.
#[test]
fn a_time_that_cannot_be_read_fails_every_operation() {
    let _permit = acquire_db_permit();
    let dir = tempfile::tempdir().unwrap();
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    let open = || -> OptimisticTransactionDB {
        let tables = [
            crate::tables::CUSTOMER_NETWORKS,
            crate::tables::CUSTOMER_NETWORK_CHANGES,
        ];
        OptimisticTransactionDB::open_cf(&options, dir.path(), tables).unwrap()
    };
    let networks = vec![office(Intranet)];
    {
        let db = open();
        let table = OwnedNetworkTable::open(&db).unwrap();
        table.replace(CUSTOMER, 1, networks.clone()).unwrap();
        // So many that the row fills the middle of the file, which is damaged.
        let times: Vec<i64> = (0..100_000).map(|n| i64::MAX - n).collect();
        let value = crate::tables::serialize(&times).unwrap();
        let map = &table.changes.map;
        map.put(&key(CUSTOMER, "office"), &value).unwrap();
        let before = sst_files(dir.path());
        db.flush_cf(map.cf).unwrap();
        drop(db);
        corrupt_new_sst(dir.path(), &before);
    }

    let db = open();
    let table = OwnedNetworkTable::open(&db).unwrap();
    let errors = [
        table
            .last_change(CUSTOMER, "office", all_time())
            .unwrap_err(),
        table.replace(CUSTOMER, 2, Vec::new()).unwrap_err(),
        table.remove(CUSTOMER).unwrap_err(),
        table.forget_changes(CUSTOMER).unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.to_string(), read_error(CUSTOMER));
        assert_eq!(
            error.downcast_ref::<rocksdb::Error>().unwrap().kind(),
            rocksdb::ErrorKind::Corruption
        );
    }
    let stored = table.get(CUSTOMER).unwrap().unwrap();
    assert_eq!((stored.revision, stored.networks), (1, networks));
}

#[test]
fn a_first_registration_is_not_a_change() {
    let f = setup();
    f.save(0, &[office(Intranet)]);
    f.save(
        1,
        &[office(Intranet), network("lab", Gateway, "192.168.0.0/24")],
    );
    // A name that had none of its addresses counted is registered only now.
    f.save(
        2,
        &[
            office(Intranet),
            network("partner", Extranet, "172.16.0.0/12"),
        ],
    );
    f.assert_times(&[("lab", &[2])]);
    f.save(
        3,
        &[
            office(Intranet),
            network("partner", Intranet, "172.16.0.0/12"),
        ],
    );
    f.assert_times(&[("lab", &[2])]);
}

#[test]
fn the_same_addresses_in_another_form_are_not_a_change() {
    let f = setup();
    let forms = [
        HostNetworkGroup::new(vec![], vec!["10.0.0.0/30".parse().unwrap()], vec![]),
        HostNetworkGroup::new(
            vec![],
            vec![
                "10.0.0.0/31".parse().unwrap(),
                "10.0.0.2/31".parse().unwrap(),
            ],
            vec![],
        ),
        HostNetworkGroup::new(vec![], vec![], vec![range("10.0.0.0", "10.0.0.3")]),
        HostNetworkGroup::new(
            vec![ip("10.0.0.0"), ip("10.0.0.3"), ip("10.0.0.1")],
            vec!["10.0.0.3/31".parse().unwrap()],
            vec![range("10.0.0.1", "10.0.0.2"), range("10.0.0.9", "10.0.0.1")],
        ),
    ];
    for (group, on) in forms.into_iter().zip(0..) {
        f.save(on, &[owned("office", Intranet, group)]);
        f.assert_times(&[]);
    }
}

#[test]
fn an_unchanged_set_and_a_change_between_internal_types_are_not_changes() {
    let f = setup();
    let partner = network("partner", Extranet, "10.200.0.0/16");
    f.save(0, &[office(Intranet), partner.clone()]);
    f.save(1, &[office(Intranet), partner.clone()]);
    f.save(2, &[partner.clone(), office(Gateway)]);
    // The Extranet network moves out of the range, and its place is taken by
    // another one.
    f.save(
        3,
        &[
            network("partner", Extranet, "172.16.0.0/12"),
            network("other", Extranet, "10.200.0.0/16"),
            office(Gateway),
        ],
    );
    f.assert_times(&[]);
}

#[test]
fn a_refused_replacement_changes_nothing() {
    let f = setup();
    let table = f.table();
    table
        .replace_with_clock(CUSTOMER, 5, vec![office(Intranet)], || day(0))
        .unwrap();
    table
        .replace_with_clock(CUSTOMER, 5, vec![], || day(1))
        .unwrap();
    let stored = table.get(CUSTOMER).unwrap();

    // Long after, when a write would drop the time.
    let stale = table
        .replace_with_clock(CUSTOMER, 4, vec![office(Intranet)], || day(500))
        .unwrap();
    assert_eq!(stale, ReplaceOutcome::Stale { stored: 5 });
    let twice = vec![office(Intranet), office(Gateway)];
    assert!(
        table
            .replace_with_clock(CUSTOMER, 6, twice, || day(500))
            .is_err()
    );
    assert_eq!(table.get(CUSTOMER).unwrap(), stored);
    f.assert_times(&[("office", &[1])]);
}

#[test]
fn a_rename_is_a_change_of_the_old_name_only() {
    let f = setup();
    f.save(0, &[office(Intranet)]);
    f.save(1, &[network("headquarters", Intranet, "10.0.0.0/8")]);
    f.assert_times(&[("office", &[1])]);
}

#[test]
fn overlapping_networks_change_on_their_own() {
    let f = setup();
    let wide = |cidr| network("wide", Intranet, cidr);
    let inner = |cidr| network("inner", Gateway, cidr);
    f.save(0, &[wide("10.0.0.0/8"), inner("10.1.0.0/16")]);
    // The addresses `inner` loses are still those of `wide`.
    f.save(1, &[wide("10.0.0.0/8"), inner("10.1.0.0/17")]);
    f.assert_times(&[("inner", &[1])]);
    // `inner` lies in the half of `wide` that stays.
    f.save(2, &[wide("10.0.0.0/9"), inner("10.1.0.0/17")]);
    f.assert_times(&[("inner", &[1]), ("wide", &[2])]);
    // An Extranet network inside both changes both.
    let partner = network("partner", Extranet, "10.1.2.0/24");
    f.save(3, &[wide("10.0.0.0/9"), inner("10.1.0.0/17"), partner]);
    f.assert_times(&[("inner", &[1, 3]), ("wide", &[2, 3])]);
    // Without `inner`, its Extranet part is still decided by the /24.
    f.save(
        4,
        &[
            wide("10.0.0.0/9"),
            network("partner", Extranet, "10.1.2.0/24"),
        ],
    );
    f.assert_times(&[("inner", &[1, 3, 4]), ("wide", &[2, 3])]);
}

/// An Extranet network that takes the addresses of one Intranet network leaves
/// another one alone that has none of them.
#[test]
fn a_partial_overlap_changes_only_who_loses_addresses() {
    let f = setup();
    let left = range_network("left", Intranet, "10.0.0.0", "10.0.0.127");
    let right = range_network("right", Intranet, "10.0.0.128", "10.0.0.255");
    f.save(0, &[left.clone(), right.clone()]);
    let partner = range_network("partner", Extranet, "10.0.0.127", "10.0.0.127");
    f.save(1, &[left, right, partner]);
    f.assert_times(&[("left", &[1])]);
}

#[test]
fn both_families_of_a_network_count() {
    let f = setup();
    let dual = |v4: &str, v6: &str| {
        owned(
            "dual",
            Intranet,
            HostNetworkGroup::new(
                vec![],
                vec![v4.parse().unwrap(), v6.parse().unwrap()],
                vec![],
            ),
        )
    };
    f.save(0, &[dual("10.0.0.0/8", "::/0")]);
    f.save(1, &[dual("10.0.0.0/8", "8000::/1")]);
    f.assert_times(&[("dual", &[1])]);
    f.save(2, &[dual("10.0.0.0/9", "8000::/1")]);
    f.assert_times(&[("dual", &[1, 2])]);
    // The same IPv4 addresses, as IPv4-mapped IPv6 addresses, are others.
    f.save(3, &[dual("::ffff:10.0.0.0/105", "8000::/1")]);
    f.assert_times(&[("dual", &[1, 2, 3])]);
    // The end of the IPv6 space.
    let end = network(
        "partner",
        Extranet,
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
    );
    f.save(4, &[dual("::ffff:10.0.0.0/105", "8000::/1"), end]);
    f.assert_times(&[("dual", &[1, 2, 3, 4])]);
}

/// A name is a key as it is, also if it starts with another one.
#[test]
fn any_name_is_told_apart() {
    let f = setup();
    let names = ["", "A", "A/1", "A/1 ", "A동 1층/본사", "a"];
    let networks = |cidr| names.map(|name| network(name, Intranet, cidr));
    f.save(0, &networks("10.0.0.0/8"));
    for (index, name) in names.into_iter().enumerate() {
        let on = i64::try_from(index).unwrap() + 1;
        let mut changed = networks("10.0.0.0/8");
        for network in &mut changed[..=index] {
            *network = self::network(&network.name, Intranet, "10.0.0.0/9");
        }
        f.save(on, &changed);
        let last = |name| f.table().last_change(CUSTOMER, name, all_time()).unwrap();
        assert_eq!(last(name), Some(day(on)), "{name:?}");
        for later in &names[index + 1..] {
            assert_eq!(last(later), None, "{later:?}");
        }
    }
    let expected: Vec<(&str, Vec<i64>)> = names
        .into_iter()
        .zip(1..)
        .map(|(name, on)| (name, vec![on]))
        .collect();
    let mut expected: Vec<(&str, &[i64])> = expected
        .iter()
        .map(|(name, days)| (*name, &days[..]))
        .collect();
    expected.sort_unstable();
    f.assert_times(&expected);
}

#[test]
fn a_write_drops_old_times_of_every_name() {
    let f = setup();
    let lab = |cidr| network("lab", Intranet, cidr);
    let shop = |cidr| network("shop", Intranet, cidr);
    f.save(
        0,
        &[
            office(Intranet),
            lab("172.16.0.0/16"),
            shop("192.168.0.0/16"),
        ],
    );
    f.save(1, &[lab("172.16.0.0/16"), shop("192.168.0.0/16")]);
    f.save(2, &[lab("172.16.0.0/17"), shop("192.168.0.0/16")]);
    f.save(3, &[lab("172.16.0.0/18"), shop("192.168.0.0/16")]);
    f.assert_times(&[("lab", &[2, 3]), ("office", &[1])]);

    // A time that is exactly 100 days old stays.
    let networks = [lab("172.16.0.0/18"), shop("192.168.0.0/16")];
    f.save(101, &networks);
    f.assert_times(&[("lab", &[2, 3]), ("office", &[1])]);

    // A nanosecond later it is gone, also when the write changes no network.
    let table = f.table();
    let after = day(101).checked_add(nanosecond()).unwrap();
    table
        .replace_with_clock(CUSTOMER, 0, networks.to_vec(), || after)
        .unwrap();
    f.assert_times(&[("lab", &[2, 3])]);

    // A name whose only time has expired is registered for the first time.
    f.save(
        102,
        &[
            lab("172.16.0.0/18"),
            shop("192.168.0.0/16"),
            office(Intranet),
        ],
    );
    f.assert_times(&[("lab", &[2, 3])]);
    // So is one whose only time expires in the write that registers it.
    f.save(103, &[shop("192.168.0.0/16"), office(Intranet)]);
    f.assert_times(&[("lab", &[3, 103])]);
    f.save(204, &[lab("172.16.0.0/18"), shop("192.168.0.0/16")]);
    f.assert_times(&[("office", &[204])]);

    // Removing the row drops old times too.
    f.save(205, &[shop("192.168.0.0/16")]);
    f.assert_times(&[("lab", &[205]), ("office", &[204])]);
    assert!(f.table().remove_with_clock(CUSTOMER, || day(305)).unwrap());
    f.assert_times(&[("lab", &[205]), ("shop", &[305])]);
}

#[test]
fn the_read_returns_the_latest_time_of_a_half_open_range() {
    let f = setup();
    for on in [0, 10, 20, 30] {
        let cidr = format!("10.0.0.0/{}", 8 + on / 10);
        f.save(on, &[network("office", Intranet, &cidr)]);
    }
    f.assert_times(&[("office", &[10, 20, 30])]);
    let table = f.table();
    let last = |range| table.last_change(CUSTOMER, "office", range).unwrap();
    assert_eq!(last(all_time()), Some(day(30)));
    assert_eq!(last(day(0)..day(30)), Some(day(20)));
    assert_eq!(
        last(day(0)..day(30).checked_add(nanosecond()).unwrap()),
        Some(day(30))
    );
    assert_eq!(last(day(20)..day(30)), Some(day(20)));
    assert_eq!(
        last(day(20).checked_add(nanosecond()).unwrap()..day(30)),
        None
    );
    assert_eq!(last(day(0)..day(10)), None);
    assert_eq!(last(day(31)..Timestamp::MAX), None);
    // Ranges that hold no time.
    assert_eq!(last(day(20)..day(20)), None);
    assert_eq!(last(day(30)..day(10)), None);

    assert_eq!(
        table.last_change(CUSTOMER, "offic", all_time()).unwrap(),
        None
    );
    assert_eq!(
        table
            .last_change(CUSTOMER + 1, "office", all_time())
            .unwrap(),
        None
    );
}

/// The clock can be set back between two writes.
#[test]
fn the_read_returns_the_latest_time_whatever_the_order() {
    let f = setup();
    f.save(0, &[office(Intranet)]);
    f.save(9, &[]);
    f.save(5, &[office(Intranet)]);
    f.assert_times(&[("office", &[9, 5])]);
    let last = f.table().last_change(CUSTOMER, "office", all_time());
    assert_eq!(last.unwrap(), Some(day(9)));
}

#[test]
fn customers_never_affect_each_other() {
    let f = setup();
    // The keys of the last customer sort right after those of the first.
    let customers = [0, 1, 0x0100, u32::MAX];
    for customer in customers {
        f.save_of(customer, 0, &[office(Intranet)]);
        f.save_of(customer, 1, &[]);
    }
    let rows_of = |days: [&[i64]; 4]| -> Vec<_> {
        customers
            .into_iter()
            .zip(days)
            .filter(|(_, days)| !days.is_empty())
            .map(|(customer, days)| {
                let times: Vec<_> = days.iter().map(|on| day(*on)).collect();
                (customer, "office".to_string(), times)
            })
            .collect()
    };
    assert_eq!(f.rows(), rows_of([&[1], &[1], &[1], &[1]]));

    // Recording.
    f.save_of(1, 2, &[office(Intranet)]);
    assert_eq!(f.rows(), rows_of([&[1], &[1, 2], &[1], &[1]]));
    // Pruning.
    f.save_of(0, 200, &[office(Intranet)]);
    assert_eq!(f.rows(), rows_of([&[], &[1, 2], &[1], &[1]]));
    // Reading.
    let last = |customer| {
        f.table()
            .last_change(customer, "office", all_time())
            .unwrap()
    };
    assert_eq!(
        customers.map(last),
        [None, Some(day(2)), Some(day(1)), Some(day(1))]
    );
    // Deleting.
    f.table().forget_changes(1).unwrap();
    assert_eq!(f.rows(), rows_of([&[], &[], &[1], &[1]]));
    f.table().forget_changes(u32::MAX).unwrap();
    assert_eq!(f.rows(), rows_of([&[], &[], &[1], &[]]));
}

#[test]
fn a_customer_leaves_nothing_after_the_removal_and_the_deletion() {
    let f = setup();
    let lab = network("lab", Intranet, "192.168.0.0/24");
    f.save_of(8, 0, &[office(Intranet), lab.clone()]);
    f.save_of(8, 1, std::slice::from_ref(&lab));
    let others = f.rows();
    f.save(0, &[office(Intranet), lab.clone()]);
    f.save(1, &[office(Intranet)]);

    // In the wrong order, the removal records changes again.
    f.table().forget_changes(CUSTOMER).unwrap();
    assert_eq!(f.rows(), others);
    assert!(f.table().remove(CUSTOMER).unwrap());
    assert_ne!(f.rows(), others);

    f.table().forget_changes(CUSTOMER).unwrap();
    assert_eq!(f.rows(), others);
    assert_eq!(f.table().get(CUSTOMER).unwrap(), None);
    assert!(f.table().get(8).unwrap().is_some());
    // An interrupted deletion can run again.
    f.table().forget_changes(CUSTOMER).unwrap();
    assert_eq!(f.rows(), others);
    // The customer is a new one now.
    f.save(2, &[office(Intranet), lab]);
    assert_eq!(f.rows(), others);
}

/// The networks and the times are written by one commit, so neither is there
/// when it fails.
#[test]
fn a_replacement_that_does_not_commit_records_nothing() {
    let f = setup();
    f.save(0, &[office(Intranet)]);
    let table = f.table();
    let txn = table.map.db.transaction();
    let mut set = OwnedNetworkSet {
        revision: 1,
        ..set_of(Vec::new())
    };
    table
        .replace_in(&txn, CUSTOMER, &mut set, || day(1))
        .unwrap();
    f.assert_times(&[]);
    let networks = [office(Intranet), network("lab", Intranet, "192.168.0.0/24")];
    f.save(2, &networks);
    assert!(crate::util::is_contention(&txn.commit().unwrap_err()));
    f.assert_times(&[]);
    assert_eq!(table.get(CUSTOMER).unwrap().unwrap().networks, networks);
}

/// A deletion and a write that overlap conflict, whichever commits first, so no
/// time from before the deletion comes back, and none it did not see stays.
#[test]
fn a_deletion_and_a_write_conflict() {
    let f = setup();
    let table = f.table();
    f.save(0, &[office(Intranet)]);
    f.save(1, &[]);

    let write = table.map.db.transaction();
    let mut set = set_of(vec![office(Intranet)]);
    table
        .replace_in(&write, CUSTOMER, &mut set, || day(2))
        .unwrap();
    table.forget_changes(CUSTOMER).unwrap();
    assert!(crate::util::is_contention(&write.commit().unwrap_err()));
    f.assert_times(&[]);

    f.save(3, &[office(Intranet)]);
    let deletion = table.map.db.transaction();
    table
        .get_in_transaction(&deletion, CUSTOMER)
        .unwrap()
        .unwrap();
    table.changes.remove_all(&deletion, CUSTOMER).unwrap();
    f.save(4, &[]);
    assert!(crate::util::is_contention(&deletion.commit().unwrap_err()));
    f.assert_times(&[("office", &[4])]);
}

/// Whatever order concurrent replacements are stored in, the times are those of
/// the sets that were stored.
#[test]
fn concurrent_replacements_record_the_sets_that_were_stored() {
    const WRITERS: u64 = 8;

    let f = setup();
    let networks = |revision: u64| {
        // Even revisions have the network, each with a range of its own.
        if revision.is_multiple_of(2) {
            let cidr = format!("10.0.0.0/{}", 8 + revision);
            vec![network("office", Intranet, &cidr)]
        } else {
            Vec::new()
        }
    };
    for customer in 0..10 {
        let store = &f.store;
        let table = f.table();
        table.replace(customer, 0, networks(0)).unwrap();
        let mut written: Vec<(OwnedNetworkSet, u64)> = std::thread::scope(|scope| {
            let writers: Vec<_> = (1..=WRITERS)
                .map(|revision| {
                    let networks = networks(revision);
                    scope.spawn(move || {
                        let table = store.customer_networks_map();
                        match table.replace(customer, revision, networks).unwrap() {
                            ReplaceOutcome::Written { previous } => {
                                Some((previous.unwrap(), revision))
                            }
                            ReplaceOutcome::Stale { .. } => None,
                        }
                    })
                })
                .collect();
            writers
                .into_iter()
                .filter_map(|writer| writer.join().unwrap())
                .collect()
        });
        written.sort_unstable_by_key(|(_, revision)| *revision);

        // Every stored set was replaced by the next one, up to the last.
        let last = table.get(customer).unwrap().unwrap();
        assert_eq!(last.revision, WRITERS);
        let mut sets: Vec<_> = written.iter().map(|(previous, _)| previous).collect();
        sets.push(&last);
        let revisions: Vec<_> = sets.iter().map(|set| set.revision).collect();
        let expected: Vec<_> = [0]
            .into_iter()
            .chain(written.iter().map(|(_, revision)| *revision))
            .collect();
        assert_eq!(revisions, expected);
        // The first set has the network, so it has a time, or addresses, before
        // each of the others.
        let expected: Vec<_> = sets
            .windows(2)
            .filter(|pair| pair[0].networks != pair[1].networks)
            .map(|pair| pair[1].updated_at)
            .collect();
        assert!(expected.is_sorted());
        let times: Vec<_> = f
            .rows()
            .into_iter()
            .filter(|(of, ..)| *of == customer)
            .flat_map(|(.., times)| times)
            .collect();
        assert_eq!(times, expected);
    }
}

#[test]
fn subtract_leaves_the_runs_only_the_first_has() {
    type Case<'a> = (&'a [(u128, u128)], &'a [(u128, u128)], &'a [(u128, u128)]);

    let max = u128::MAX;
    let cases: [Case; 9] = [
        (&[(1, 5)], &[], &[(1, 5)]),
        (&[], &[(1, 5)], &[]),
        (&[(1, 5)], &[(1, 5)], &[]),
        (&[(1, 5)], &[(0, 0), (6, 9)], &[(1, 5)]),
        (&[(1, 9)], &[(0, 2), (4, 4), (8, 12)], &[(3, 3), (5, 7)]),
        (&[(1, 3), (5, 7), (9, 11)], &[(3, 9)], &[(1, 2), (10, 11)]),
        (&[(1, 3), (5, 7)], &[(0, 20)], &[]),
        (&[(0, max)], &[(0, 0), (max, max)], &[(1, max - 1)]),
        (&[(0, max)], &[(5, max)], &[(0, 4)]),
    ];
    for (a, b, expected) in cases {
        assert_eq!(subtract(a, b), expected, "{a:?} without {b:?}");
    }
}

/// Compares random sets with the addresses the rule counts, one by one, in a
/// small space.
#[test]
fn a_change_is_exactly_a_difference_in_the_counted_addresses() {
    let base = u32::from(Ipv4Addr::new(10, 0, 1, 0));
    let mut state = 0x1f2e_3d4c_u32;
    let mut next = |bound: u32| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state % bound
    };
    let counted = |set: &OwnedNetworkSet, name: &str| -> Vec<u32> {
        let Some(network) = set.networks.iter().find(|network| network.name == name) else {
            return Vec::new();
        };
        if !is_internal_type(network.network_type) {
            return Vec::new();
        }
        let entries = v4_entries(&network.group);
        (base..base + 64)
            .filter(|addr| {
                entries
                    .iter()
                    .any(|(start, end)| (start..=end).contains(&addr))
                    && decided_internal(set, *addr)
            })
            .collect()
    };
    let mut seen = [0; 3];
    for round in 0..2_000 {
        let before = random_set(base, &mut next);
        // Another set, or the same with one network taken from another.
        let mut after = random_set(base, &mut next);
        if next(2) == 0 {
            let network = after.networks.swap_remove(0);
            after.networks.clone_from(&before.networks);
            after.networks.retain(|other| other.name != network.name);
            after.networks.push(network);
        }
        let changes: HashMap<_, _> = changes(&before.networks, &after.networks)
            .into_iter()
            .collect();
        for name in ["n0", "n1", "n2", "n3", "n4"] {
            let (old, new) = (counted(&before, name), counted(&after, name));
            let expected = if old == new {
                None
            } else if old.is_empty() {
                Some(Change::Registered)
            } else {
                Some(Change::Changed)
            };
            seen[expected.map_or(0, |change| change as usize + 1)] += 1;
            assert_eq!(
                changes.get(name).copied(),
                expected,
                "round {round}, {name}: {before:?} then {after:?}"
            );
        }
    }
    assert!(seen.iter().all(|count| *count > 500), "{seen:?}");
}

/// The most networks and entries a caller saves, where every network has every
/// address and the Extranet ones split them into many runs.
#[test]
fn the_largest_sets_are_compared() {
    const NETWORKS: u32 = 256;
    const ENTRIES: u32 = 1024;

    let hosts = |of: u32| {
        (0..ENTRIES)
            .map(|index| IpAddr::V4(Ipv4Addr::from((10 << 24) + (of * ENTRIES + index) * 2)))
            .collect::<Vec<_>>()
    };
    let wide = |of: u32| {
        // As many entries, which all cover the hosts of every network.
        let ranges = (0..ENTRIES)
            .map(|index| IpAddr::V4(Ipv4Addr::from((9 << 24) + index))..=ip("10.255.255.255"))
            .collect();
        owned(
            &format!("intranet {of}"),
            Intranet,
            HostNetworkGroup::new(Vec::new(), Vec::new(), ranges),
        )
    };
    let extranet = |of: u32| {
        owned(
            &format!("extranet {of}"),
            Extranet,
            HostNetworkGroup::new(hosts(of), Vec::new(), Vec::new()),
        )
    };
    let before: Vec<_> = (0..NETWORKS / 2)
        .flat_map(|of| [wide(of), extranet(of)])
        .collect();
    let mut after = before.clone();
    assert_eq!(changes(&before, &after), []);
    // One address more for each Intranet network, the last one compared.
    let last = after.last_mut().unwrap();
    let mut fewer = last.group.hosts().to_vec();
    fewer.pop();
    last.group = HostNetworkGroup::new(fewer, Vec::new(), Vec::new());
    let changed = changes(&before, &after);
    assert_eq!(changed.len(), usize::try_from(NETWORKS / 2).unwrap());
    assert!(changed.iter().all(|(_, change)| *change == Change::Changed));

    // The same addresses in other entries.
    let mut other_form = before.clone();
    for network in &mut other_form {
        if network.network_type == Intranet {
            let whole = vec![range("9.0.0.0", "10.255.255.255")];
            network.group = HostNetworkGroup::new(Vec::new(), Vec::new(), whole);
        }
    }
    assert_eq!(changes(&before, &other_form), []);
}
