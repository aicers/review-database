//! Tests of the last receipt per sensor and kind: whose it is when a sensor moves,
//! which sensors and kinds the read returns, and what a customer's deletion removes.

use super::*;

/// When a slot at [`NOON`] is received.
const FIRST: i64 = NOON + 6 * MINUTE;
/// When [`C`] moves back in the tests in which it does.
const BACK: i64 = NOON + 51 * MINUTE;

impl Fixture {
    /// Returns the sensor, kind and time of each receipt `customer` reads.
    fn receipts(&self, customer: u32) -> Vec<(String, Kind, i64)> {
        self.store
            .dai_sensor_kind_receipts(customer)
            .unwrap()
            .into_iter()
            .map(|receipt| (receipt.sensor, receipt.kind, receipt.time))
            .collect()
    }

    /// Returns the receipts of each site the collection status of `customer` has,
    /// as [`receipts`](Self::receipts) gives them.
    fn status_receipts(&self, customer: u32) -> Vec<(String, Kind, i64)> {
        let now = self.store.dai_collection_status(customer, at(100)).unwrap();
        now.sites
            .into_iter()
            .flat_map(|site| site.receipts)
            .filter_map(|receipt| Some((receipt.sensor?, receipt.kind, receipt.time?)))
            .collect()
    }

    /// Asserts that both reads give `customer` the `expected` times of [`C`] and
    /// nothing else.
    fn assert_receipts(&self, customer: u32, expected: &[(Kind, i64)]) {
        let expected: Vec<_> = expected
            .iter()
            .map(|(kind, time)| (C.to_string(), *kind, *time))
            .collect();
        assert_eq!(self.receipts(customer), expected, "{customer}");
        assert_eq!(self.status_receipts(customer), expected, "{customer}");
    }

    /// Stores a lease of [`C`] in the slot starting at `slot`, 6 minutes later.
    fn receive_lease(&self, slot: i64) {
        self.store_slot(Kind::DhcpLease, slot, vec![lease(slot, None)]);
    }

    /// Stores that observations of (`sensor`, `kind`) were stored for `customer`.
    fn put_receipt(&self, sensor: &str, kind: Kind, customer_id: u32, time: i64) {
        let dai = self.dai();
        dai.write(|txn| {
            dai.put_kind_receipt(txn, sensor, kind, KindReceiptRow { customer_id, time })
        })
        .unwrap();
    }
}

/// A store in which [`C`] delivered a lease and a Kerberos logon to [`CUSTOMER`],
/// and [`OTHER`] has device identification on.
fn received() -> Fixture {
    let f = setup_for(CUSTOMER);
    f.receive_lease(at(0));
    f.store_slot(Kind::Kerberos, at(0), vec![kerberos(at(0), at(1))]);
    f.assert_receipts(
        CUSTOMER,
        &[(Kind::DhcpLease, FIRST), (Kind::Kerberos, FIRST)],
    );
    f.assert_receipts(OTHER, &[]);
    f
}

#[test]
fn a_moved_sensor_shows_no_time_of_the_earlier_customer() {
    for via in VIAS {
        let f = received();
        give_c_to(f.db(), via, OTHER, MOVE);
        f.assert_receipts(OTHER, &[]);
        f.assert_receipts(CUSTOMER, &[]);

        // One kind is received, and the other is not.
        f.cursors(&[C], at(32));
        f.receive_lease(BORDER);
        f.assert_receipts(OTHER, &[(Kind::DhcpLease, at(41))]);
        f.assert_receipts(CUSTOMER, &[]);
        assert_eq!(f.receipt(C, Kind::Kerberos), Some((CUSTOMER, FIRST)));
    }
}

#[test]
fn a_sensor_that_returns_has_the_times_no_other_customer_replaced() {
    for via in VIAS {
        // Nothing was received meanwhile.
        let f = received();
        give_c_to(f.db(), via, OTHER, MOVE);
        give_c_to(f.db(), via, CUSTOMER, BACK);
        let both = [(Kind::DhcpLease, FIRST), (Kind::Kerberos, FIRST)];
        f.assert_receipts(CUSTOMER, &both);
        f.assert_receipts(OTHER, &[]);
        drop(f);

        // A lease was.
        let f = received();
        give_c_to(f.db(), via, OTHER, MOVE);
        f.cursors(&[C], at(32));
        f.receive_lease(BORDER);
        give_c_to(f.db(), via, CUSTOMER, BACK);
        f.assert_receipts(CUSTOMER, &[(Kind::Kerberos, FIRST)]);
        f.assert_receipts(OTHER, &[]);
        f.receive_lease(at(55));
        f.assert_receipts(
            CUSTOMER,
            &[(Kind::DhcpLease, at(61)), (Kind::Kerberos, FIRST)],
        );
    }
}

#[test]
fn a_slot_without_a_stored_observation_is_no_receipt() {
    let f = received();
    f.store_slot(Kind::DhcpLease, at(5), Vec::new());
    f.assert_receipts(
        CUSTOMER,
        &[(Kind::DhcpLease, FIRST), (Kind::Kerberos, FIRST)],
    );
}

#[test]
fn the_receipts_come_by_sensor_and_kind_whatever_the_settings() {
    let f = setup();
    // Neither in name nor in kind order, one of a kind that is off, and those of
    // another customer's sensor and of a name both customers' nodes give.
    for (sensor, kind, customer, time) in [
        (C, Kind::DnsName, CUSTOMER, at(1)),
        (A, Kind::NeighborDiscovery, CUSTOMER, at(2)),
        (A, Kind::Dhcpv6Lease, CUSTOMER, at(3)),
        (A, Kind::SynFingerprint, CUSTOMER, at(4)),
        (A, Kind::DhcpLease, CUSTOMER, at(5)),
        (D, Kind::DhcpLease, OTHER, at(6)),
        (SHARED, Kind::DhcpLease, CUSTOMER, at(7)),
    ] {
        f.put_receipt(sensor, kind, customer, time);
    }
    let mut of_a = [
        (Kind::NeighborDiscovery, at(2)),
        (Kind::Dhcpv6Lease, at(3)),
        (Kind::SynFingerprint, at(4)),
        (Kind::DhcpLease, at(5)),
    ];
    of_a.sort_unstable_by_key(|(kind, _)| kind_number(*kind));
    let mut expected: Vec<_> = of_a
        .into_iter()
        .map(|(kind, time)| (A.to_string(), kind, time))
        .collect();
    expected.push((C.to_string(), Kind::DnsName, at(1)));
    let before = f.dump();
    assert_eq!(f.receipts(CUSTOMER), expected);
    assert_eq!(f.receipts(OTHER), [(D.to_string(), Kind::DhcpLease, at(6))]);
    assert_eq!(f.receipts(99), []);
    assert_eq!(f.dump(), before);

    // A kind that is turned off, and device identification as a whole.
    let revision = f.dai().settings(CUSTOMER).unwrap().revision;
    let mut kinds = DaiSettings::default().enabled_observation_kinds();
    kinds.retain(|kind| *kind != Kind::Dhcpv6Lease);
    let update = DaiSettingsUpdate {
        observation_kinds: kinds,
        ..settings_update(true)
    };
    f.dai()
        .set_settings(CUSTOMER, revision, &update, &at(8))
        .unwrap();
    assert_eq!(f.receipts(CUSTOMER), expected);
    f.set_enabled(CUSTOMER, false, at(9));
    assert_eq!(f.receipts(CUSTOMER), expected);
}

#[test]
fn only_a_sensor_the_nodes_give_the_customer_has_receipts() {
    // A site goes on listing it after it moved.
    let f = received();
    f.dai()
        .create_site(CUSTOMER, "east", &[C.to_string()], &[], &at(7))
        .unwrap();
    let both = [(Kind::DhcpLease, FIRST), (Kind::Kerberos, FIRST)];
    f.assert_receipts(CUSTOMER, &both);
    f.move_c(OTHER, MOVE);
    f.assert_receipts(CUSTOMER, &[]);
    f.assert_receipts(OTHER, &[]);
    f.cursors(&[C], at(32));
    f.receive_lease(BORDER);
    f.assert_receipts(CUSTOMER, &[]);
    f.assert_receipts(OTHER, &[(Kind::DhcpLease, at(41))]);
    drop(f);

    // No customer has it any more.
    let f = received();
    let id = node_named(f.db(), "c").id;
    node_table(f.db(), MOVE).remove(id).unwrap();
    assert_eq!((f.receipts(CUSTOMER), f.receipts(OTHER)), (vec![], vec![]));
    assert_eq!(f.receipt(C, Kind::DhcpLease), Some((CUSTOMER, FIRST)));
}

#[test]
fn deleting_a_customer_removes_the_receipts_that_name_it() {
    for via in VIAS {
        // C was in the default site, which lists none, so no list names it.
        let f = received();
        f.put_receipt(D, Kind::DhcpLease, OTHER, at(6));
        f.put_receipt(A, Kind::DhcpLease, CUSTOMER, at(6));
        give_c_to(f.db(), via, OTHER, MOVE);
        f.cursors(&[C], at(32));
        f.receive_lease(BORDER);
        let of_other = f.receipts(OTHER);
        assert_eq!(of_other.len(), 2);

        f.delete_dai(CUSTOMER);
        assert_eq!(f.receipt(C, Kind::Kerberos), None, "{via:?}");
        assert_eq!(f.receipt(A, Kind::DhcpLease), None);
        assert_eq!(f.receipts(OTHER), of_other);
        let left = f.rows(super::super::super::super::DAI_SENSOR_KIND_RECEIPTS);
        assert_eq!(left.len(), 2);

        // Neither does a sensor that returns show any of it.
        give_c_to(f.db(), via, CUSTOMER, BACK);
        assert_eq!(f.receipts(CUSTOMER), []);
    }
}

#[test]
fn deleting_the_customer_a_sensor_has_now_removes_all_its_receipts() {
    let f = received();
    f.move_c(OTHER, MOVE);
    f.cursors(&[C], at(32));
    f.receive_lease(BORDER);
    f.delete_dai(OTHER);
    assert_eq!(
        f.rows(super::super::super::super::DAI_SENSOR_KIND_RECEIPTS),
        []
    );
}
