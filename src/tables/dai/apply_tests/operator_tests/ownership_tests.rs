//! Tests of the ownership history a device detail shows: the earlier owners
//! of the identifiers a device holds and the identifiers it held before.

use super::*;
use crate::DaiDeviceDetail;

const HOST: &str = "HOST$@CORP.EXAMPLE";

/// An identifier with the times it left a device.
type Left = Vec<(Identifier, i64)>;

fn account(value: &str) -> Identifier {
    Identifier {
        kind: IdentifierKind::MachineAccount,
        value: value.to_string(),
    }
}

impl Fixture {
    fn detail(&self, device: Uuid) -> DaiDeviceDetail {
        self.store
            .dai_device(CUSTOMER, device, NOW)
            .unwrap()
            .expect("the device exists")
    }

    /// Returns the earlier owners of `id`, which `device` holds, as its
    /// detail lists them.
    fn owners_shown(&self, device: Uuid, id: &Identifier) -> Vec<(Uuid, i64)> {
        self.detail(device)
            .identifiers
            .into_iter()
            .find(|held| held.identifier == id.into())
            .expect("the device holds the identifier")
            .earlier_owners
            .into_iter()
            .map(|owner| (owner.device, owner.left))
            .collect()
    }

    /// Returns the earlier identifiers of `device` as its detail lists them.
    fn earlier_shown(&self, device: Uuid) -> Left {
        self.detail(device)
            .earlier_identifiers
            .into_iter()
            .map(|earlier| ((&earlier.identifier).into(), earlier.left))
            .collect()
    }

    /// Sets or removes the machine account of `device` at `now`.
    fn mark(&self, device: Uuid, value: Option<&str>, now: i64) {
        self.dai()
            .change_machine_account(CUSTOMER, device, self.device(device).version, value, &now)
            .unwrap();
    }
}

/// Returns a fixture whose MAC 1 evidence aging moved at the time returned
/// from the first to the second device returned, which holds MAC 1 alone.
fn aged() -> (Fixture, Uuid, Uuid, i64) {
    let f = setup();
    f.update_settings(|update| update.evidence_aging_secs = 86_400);
    f.applied(A, &long(m(0), "10.0.0.1", 1));
    let old = f.owner(1);
    let moved = NOON + 2 * DAY;
    f.applied(A, &long(moved, "10.0.0.1", 1));
    let new = f.owner(1);
    assert_ne!(old, new);
    (f, old, new, moved)
}

#[test]
fn a_mac_that_aged_out_shows_on_both_devices_with_one_time() {
    let (f, old, new, moved) = aged();
    f.applied(A, &long(moved, "10.0.0.7", 7));
    assert_eq!(f.owners_shown(new, &mac_id(1)), [(old, moved)]);
    assert_eq!(f.earlier_shown(new), []);
    assert_eq!(f.earlier_shown(old), [(mac_id(1), moved)]);
    assert_eq!(f.detail(old).identifiers, []);
    // A device whose identifier never moved shows neither.
    let other = f.owner(7);
    assert_eq!(f.owners_shown(other, &mac_id(7)), []);
    assert_eq!(f.earlier_shown(other), []);
}

#[test]
fn a_mac_an_import_removed_shows_with_and_without_a_next_device() {
    let f = setup();
    let first = device_of(&f.import_at(m(0), &[row("asset-1", &[1, 2, 3])])[0]);
    f.import_at(m(10), &[row("asset-1", &[3])]);
    // Two that left at one time are in the order of their values, before
    // and after one of them was taken.
    let left = [(mac_id(1), m(10)), (mac_id(2), m(10))];
    assert_eq!(f.earlier_shown(first), left);
    let second = device_of(&f.import_at(m(20), &[row("asset-2", &[1])])[0]);
    assert_eq!(f.earlier_shown(first), left);
    assert_eq!(f.owners_shown(second, &mac_id(1)), [(first, m(10))]);
    assert_eq!(f.owners_shown(first, &mac_id(3)), []);
    assert_eq!(f.earlier_shown(second), []);
    // One that leaves later comes first.
    f.import_at(m(30), &[row("asset-1", &[])]);
    let latest = [(mac_id(3), m(30)), left[0].clone(), left[1].clone()];
    assert_eq!(f.earlier_shown(first), latest);
    // Another customer's device shows nothing of it.
    let foreign = f.dai().import_devices(OTHER, &[row("asset-1", &[])], &NOW);
    let foreign = device_of(&foreign.unwrap()[0]);
    let detail = f.store.dai_device(OTHER, foreign, NOW).unwrap().unwrap();
    assert_eq!(detail.earlier_identifiers, []);
}

#[test]
fn an_identifier_that_came_back_is_no_earlier_one_and_lists_every_holding() {
    let f = setup();
    let first = device_of(&f.import_at(m(0), &[row("asset-1", &[])])[0]);
    let second = device_of(&f.import_at(m(0), &[row("asset-2", &[])])[0]);
    let host = account(HOST);
    f.mark(first, Some(HOST), m(1));
    f.mark(first, None, m(2));
    // No device holds it.
    assert_eq!(f.earlier_shown(first), [(host.clone(), m(2))]);
    f.mark(second, Some(HOST), m(3));
    assert_eq!(f.owners_shown(second, &host), [(first, m(2))]);
    f.mark(second, None, m(4));
    f.mark(first, Some(HOST), m(5));
    assert_eq!(
        f.owners_shown(first, &host),
        [(second, m(4)), (first, m(2))]
    );
    assert_eq!(f.earlier_shown(first), []);
    assert_eq!(f.earlier_shown(second), [(host.clone(), m(4))]);
    // Left again: once, with the last time.
    f.mark(first, None, m(6));
    assert_eq!(f.earlier_shown(first), [(host.clone(), m(6))]);
    f.mark(second, Some(HOST), m(7));
    assert_eq!(
        f.owners_shown(second, &host),
        [(first, m(6)), (second, m(4)), (first, m(2))]
    );
}

#[test]
fn owners_an_identifier_left_at_one_time_are_listed_the_later_holder_first() {
    // An import at a time before the aging move ends both holdings at it.
    let (f, first, second, moved) = aged();
    let removal = moved - DAY;
    f.import_at(removal, &[row("asset-1", &[1])]);
    f.import_at(removal, &[row("asset-1", &[])]);
    let third = device_of(&f.import_at(moved, &[row("asset-2", &[1])])[0]);
    assert_eq!(
        f.owners_shown(third, &mac_id(1)),
        [(second, removal), (first, removal)]
    );
    for device in [first, second] {
        assert_eq!(f.earlier_shown(device), [(mac_id(1), removal)]);
    }
}

#[test]
fn a_merge_of_the_old_and_the_new_device_hides_the_move() {
    for old_survives in [true, false] {
        let (f, old, new, _) = aged();
        let (survivor, absorbed) = if old_survives { (old, new) } else { (new, old) };
        f.merge(survivor, &[absorbed]).unwrap();
        for id in [survivor, absorbed] {
            assert_eq!(f.detail(id).device, survivor);
            assert_eq!(f.owners_shown(id, &mac_id(1)), []);
            assert_eq!(f.earlier_shown(id), []);
        }
    }
}

#[test]
fn a_merge_of_the_old_device_gives_its_history_to_the_survivor() {
    let (f, old, new, moved) = aged();
    f.applied(A, &long(moved, "10.0.0.3", 3));
    let third = f.owner(3);
    f.merge(third, &[old]).unwrap();
    assert_eq!(f.owners_shown(new, &mac_id(1)), [(third, moved)]);
    assert_eq!(f.earlier_shown(new), []);
    for id in [third, old] {
        assert_eq!(f.earlier_shown(id), [(mac_id(1), moved)]);
        assert_eq!(f.owners_shown(id, &mac_id(3)), []);
    }
}

#[test]
fn a_history_row_naming_an_old_id_shows_the_current_device() {
    use super::super::super::device::alias_key;

    let (f, old, new, moved) = aged();
    let former = Uuid::from_u128(7);
    f.put(
        super::super::super::super::DAI_DEVICE_ALIASES,
        &alias_key(CUSTOMER, former),
        &AliasRow {
            current: old,
            time: NOON,
            reason: AliasReason::Merged,
        },
    );
    let mut history = f.identifier(&mac_id(1)).unwrap();
    history.earlier_owners[0].device = former;
    f.put(
        super::super::super::super::DAI_DEVICE_IDENTIFIERS,
        &identifier_key(CUSTOMER, &mac_id(1)),
        &history,
    );
    assert_eq!(f.owners_shown(new, &mac_id(1)), [(old, moved)]);
    assert_eq!(f.earlier_shown(old), [(mac_id(1), moved)]);
}

#[test]
fn a_split_moves_an_identifier_with_its_history() {
    let (f, old, new, moved) = aged();
    // The device that holds MAC 1 now also gets MAC 2 and loses MAC 3.
    f.import_at(moved, &[row("asset-1", &[1, 2, 3])]);
    let removal = moved + HOUR;
    f.import_at(removal, &[row("asset-1", &[1, 2])]);
    assert_eq!(f.earlier_shown(new), [(mac_id(3), removal)]);
    let split = f.split(new, &[mac_id(1)]).unwrap();
    assert_eq!(f.owners_shown(split, &mac_id(1)), [(old, moved)]);
    assert_eq!(f.earlier_shown(split), []);
    assert_eq!(f.owners_shown(new, &mac_id(2)), []);
    assert_eq!(f.earlier_shown(new), [(mac_id(3), removal)]);
    assert_eq!(f.earlier_shown(old), [(mac_id(1), moved)]);
}

#[test]
fn a_split_takes_the_earlier_holdings_of_the_device_too() {
    let f = setup();
    let device = device_of(&f.import_at(m(0), &[row("asset-1", &[1])])[0]);
    let other = device_of(&f.import_at(m(0), &[row("asset-2", &[])])[0]);
    let host = account(HOST);
    for (holder, time) in [(device, 1), (other, 3)] {
        f.mark(holder, Some(HOST), m(time));
        f.mark(holder, None, m(time + 1));
    }
    f.mark(device, Some(HOST), m(5));
    let split = f.split(device, std::slice::from_ref(&host)).unwrap();
    assert_eq!(f.owners_shown(split, &host), [(other, m(4)), (split, m(2))]);
    assert_eq!(f.earlier_shown(split), []);
    assert_eq!(f.earlier_shown(device), []);
    assert_eq!(f.earlier_shown(other), [(host, m(4))]);
}

#[test]
fn owners_retention_deleted_are_gone_from_both_lists() {
    let (f, old, new, moved) = aged();
    f.retention(moved + 181 * DAY);
    assert!(f.devices().contains_key(&old));
    assert_eq!(f.owners_shown(new, &mac_id(1)), []);
    assert_eq!(f.earlier_shown(old), []);
}
