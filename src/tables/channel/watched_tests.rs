//! The channels that are watched for alerts.

use super::*;
use crate::{
    Store,
    tables::{
        alert_setting::AlertSettingChanged,
        alert_test_store::{TestStore, one_succeeded, race},
        txn::hook,
    },
};

fn fields(name: &str) -> ChannelFields {
    ChannelFields {
        name: name.to_string(),
        segment: ChannelSegment::Unspecified,
        members: Vec::new(),
        store_all: None,
    }
}

fn set(store: &Store, customer: u32, id: u32, on: bool) -> Result<AlertSettingRevision> {
    let table = store.channels_map();
    table.set_watched(customer, id, on, table.watched(customer)?.revision)
}

fn ids(channels: &[Channel]) -> Vec<u32> {
    channels.iter().map(|channel| channel.id).collect()
}

fn watched(store: &Store, customer: u32) -> Vec<u32> {
    ids(&store.channels_map().watched(customer).unwrap().value)
}

fn all_watched(store: &Store) -> Vec<(u32, Vec<u32>)> {
    let all = store.channels_map().all_watched().unwrap();
    for (customer, setting) in &all {
        let of = store.channels_map().watched(*customer).unwrap();
        assert_eq!(setting, &of);
    }
    all.into_iter()
        .map(|(customer, setting)| (customer, ids(&setting.value)))
        .collect()
}

#[test]
fn watching_is_turned_on_and_off() {
    let mut test = TestStore::new();
    let store = test.store();
    let table = store.channels_map();
    let [a, b] = ["a", "b"].map(|name| table.add(1, &fields(name)).unwrap());
    let other = table.add(300, &fields("a")).unwrap();
    assert_eq!(all_watched(store), []);
    let never = table.watched(1).unwrap();
    assert_eq!(never.revision, AlertSettingRevision::default());

    let first = set(store, 1, b, true).unwrap();
    // Twice, which is accepted and gives a new revision.
    assert_ne!(set(store, 1, b, true).unwrap(), first);
    set(store, 1, a, true).unwrap();
    set(store, 300, other, true).unwrap();
    assert_eq!(all_watched(store), [(1, vec![a, b]), (300, vec![other])]);

    set(store, 1, b, false).unwrap();
    set(store, 1, b, false).unwrap();
    assert_eq!(watched(store, 1), [a]);
    test.reopen();
    let store = test.store();
    assert_eq!(all_watched(store), [(1, vec![a]), (300, vec![other])]);
    set(store, 1, a, false).unwrap();
    assert_eq!(all_watched(store), [(300, vec![other])]);
}

#[test]
fn a_channel_that_does_not_exist_is_not_watched() {
    let test = TestStore::new();
    let table = test.store().channels_map();
    let id = table.add(1, &fields("a")).unwrap();
    for (customer_id, id) in [(1, id + 1), (2, id)] {
        for on in [true, false] {
            test.assert_refused(&ChannelError::NotFound { customer_id, id }, |store| {
                set(store, customer_id, id, on)
            });
        }
    }
}

#[test]
fn a_changed_channel_stays_watched_and_a_removed_one_does_not() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.channels_map();
    let [a, b, unwatched] = ["a", "b", "c"].map(|name| table.add(1, &fields(name)).unwrap());
    let other = table.add(2, &fields("a")).unwrap();
    for id in [a, b] {
        set(store, 1, id, true).unwrap();
    }
    let of_other = set(store, 2, other, true).unwrap();

    let before = table.watched(1).unwrap();
    table
        .update(1, &before.value[0], &fields("renamed"))
        .unwrap();
    let renamed = table.watched(1).unwrap();
    assert_eq!(renamed.value[0].name, "renamed");
    assert_eq!(renamed.revision, before.revision);
    // Removing a channel that is not watched changes nothing of the watched ones.
    table.remove(1, unwatched).unwrap();
    assert_eq!(table.watched(1).unwrap(), renamed);

    table.remove(1, a).unwrap();
    let removed = table.watched(1).unwrap();
    assert_eq!(ids(&removed.value), [b]);
    assert_ne!(removed.revision, before.revision);
    table.remove_all(1).unwrap();
    let none = table.watched(1).unwrap();
    assert_eq!(none.value, Vec::new());
    assert_ne!(none.revision, removed.revision);
    // Again, with nothing left.
    table.remove_all(1).unwrap();
    assert_eq!(table.watched(1).unwrap(), none);
    assert_eq!(all_watched(store), [(2, vec![other])]);
    assert_eq!(table.watched(2).unwrap().revision, of_other);
}

#[test]
fn a_write_on_an_old_revision_is_refused() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.channels_map();
    let [a, b] = ["a", "b"].map(|name| table.add(1, &fields(name)).unwrap());
    let never = table.watched(1).unwrap().revision;
    let on = table.set_watched(1, a, true, never).unwrap();
    // The channel that was read as watched is removed.
    table.remove(1, a).unwrap();
    let current = table.watched(1).unwrap().revision;
    for old in [never, on] {
        for id in [a, b] {
            test.assert_refused(&AlertSettingChanged { current }, |store| {
                store.channels_map().set_watched(1, id, true, old)
            });
        }
    }
    // Written anew.
    let again = table.set_watched(1, b, true, current).unwrap();
    for old in [never, on, current] {
        test.assert_refused(&AlertSettingChanged { current: again }, |store| {
            store.channels_map().set_watched(1, b, false, old)
        });
    }
}

#[test]
fn one_of_two_writes_on_a_revision_succeeds() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.channels_map();
    let [a, b] = ["a", "b"].map(|name| table.add(1, &fields(name)).unwrap());
    for round in 0..20 {
        let revision = table.watched(1).unwrap().revision;
        let write = |id| {
            Box::new(move || {
                let table = store.channels_map();
                table.set_watched(1, id, round % 2 == 0, revision)
            }) as Box<dyn FnOnce() -> Result<AlertSettingRevision> + Send>
        };
        // Both on the same channel in some rounds.
        let (current, refused): (_, AlertSettingChanged) =
            one_succeeded(race([write(a), write(if round % 3 == 0 { a } else { b })]));
        assert_eq!(refused, AlertSettingChanged { current });
        assert_eq!(table.watched(1).unwrap().revision, current);
    }
}

#[test]
fn a_channel_that_is_removed_meanwhile_is_not_watched() {
    let test = TestStore::new();
    let store = test.store();
    let table = store.channels_map();
    for all in [true, false] {
        let id = table.add(1, &fields("a")).unwrap();
        hook::before_next_commit(move |db| {
            let table = ChannelTable::open(db).unwrap();
            if all {
                table.remove_all(1).unwrap();
            } else {
                table.remove(1, id).unwrap();
            }
        });
        let error = set(store, 1, id, true).unwrap_err();
        hook::assert_ran();
        let not_found = ChannelError::NotFound { customer_id: 1, id };
        assert_eq!(error.downcast_ref(), Some(&not_found));
        assert!(table.watched.get(&1u32.to_be_bytes()).unwrap().is_none());
    }

    for round in 0..40 {
        let id = table.add(1, &fields("a")).unwrap();
        let _ = race([
            Box::new(|| set(store, 1, id, true).map(drop))
                as Box<dyn FnOnce() -> Result<()> + Send>,
            Box::new(|| {
                let table = store.channels_map();
                if round % 2 == 0 {
                    table.remove(1, id).map(drop)
                } else {
                    table.remove_all(1)
                }
            }),
        ]);
        // The raw row, since reading leaves out what does not exist.
        assert!(table.watched.get(&1u32.to_be_bytes()).unwrap().is_none());
    }
}
