//! Tests of the site of time series generation policies: the check of a policy
//! save, what a site write does to the policies, the check of a site write
//! without saving, and the removal of a site.

use super::{
    channel_tests::{P0, P1, channel, channels_only},
    *,
};
use crate::{
    DaiFollowedSite, DaiFollowingPolicy, DaiSiteWriteCheck, ModelInstance, PolicySite, PolicyState,
    tables::{HookPoint, set_hook},
};

/// The sites of a policy, given as the effective time and token of each row.
fn rows(sites: &[(i64, &str)]) -> Vec<PolicySite> {
    sites
        .iter()
        .map(|(effective_time, site)| PolicySite {
            effective_time: *effective_time,
            site: (*site).to_string(),
        })
        .collect()
}

/// An update of the sensors and the channels.
fn both<'a>(sensors: &'a [String], channels: &'a [ChannelMember]) -> DaiSiteUpdate<'a> {
    DaiSiteUpdate {
        name: None,
        sensors: Some(sensors),
        channels: Some(channels),
    }
}

/// An update of the sensors alone.
fn sensors_only(sensors: &[String]) -> DaiSiteUpdate<'_> {
    DaiSiteUpdate {
        sensors: Some(sensors),
        ..DaiSiteUpdate::default()
    }
}

/// Sites each with the sensors given, ordered by token.
fn groups(sites: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    let mut groups: Vec<_> = sites
        .iter()
        .map(|(site, sensors)| ((*site).to_string(), names(sensors)))
        .collect();
    groups.sort_unstable();
    groups
}

fn following(id: u32, name: &str, site: DaiFollowedSite) -> DaiFollowingPolicy {
    DaiFollowingPolicy {
        id,
        name: name.to_string(),
        site,
    }
}

fn stored(site: &str) -> DaiFollowedSite {
    DaiFollowedSite::Stored(site.to_string())
}

/// The generator of [`CUSTOMER`], on the node `e`.
fn generator(f: &Fixture) -> ModelInstance {
    let node = f
        .store
        .node_map()
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == "e")
        .unwrap();
    ModelInstance {
        node_id: node.id,
        agent_key: "crusher".to_string(),
    }
}

impl Fixture {
    pub(super) fn save(&self, name: &str, sensors: &[&str], site: Option<&str>) -> Result<u32> {
        let mut new = policy(name, sensors);
        new.site = site.map(str::to_string);
        self.insert_policy(new)
    }

    pub(super) fn policy(&self, id: u32) -> TimeSeriesGenerationPolicy {
        self.store
            .time_series_generation_policy_map()
            .get_by_id(id)
            .unwrap()
            .unwrap()
    }

    fn policies(&self) -> Vec<TimeSeriesGenerationPolicy> {
        self.store
            .time_series_generation_policy_map()
            .iter(rocksdb::Direction::Forward, None)
            .collect::<Result<_>>()
            .unwrap()
    }

    /// Updates the policy `id`, changing it by `change`, without comparing the
    /// site or giving one unless `change` does.
    pub(super) fn change(
        &self,
        id: u32,
        change: impl FnOnce(&mut TimeSeriesGenerationPolicyUpdate),
    ) -> Result<()> {
        let mut old = TimeSeriesGenerationPolicyUpdate::from(self.policy(id));
        old.site = None;
        let mut new = old.clone();
        change(&mut new);
        self.store
            .time_series_generation_policy_map()
            .update(id, &old, &new)
    }

    /// Checks a site write without saving and then makes it, and asserts that
    /// the check writes nothing, that the two agree, and that the write
    /// changes just the policies that follow. Returns the check and the token
    /// of the site, or none if policies block the write.
    fn site_write(
        &self,
        token: Option<&str>,
        update: &DaiSiteUpdate<'_>,
        now: i64,
    ) -> (DaiSiteWriteCheck, Option<String>) {
        let before = self.dump();
        let policies = self.policies();
        let (check, written) = if let Some(token) = token {
            let check = self.store.check_dai_site_update(CUSTOMER, token, update);
            assert_eq!(self.dump(), before);
            let written = self
                .dai()
                .update_site(CUSTOMER, token, update, &now)
                .map(|()| token.to_string());
            (check, written)
        } else {
            let (name, sensors, channels) = (
                update.name.unwrap(),
                update.sensors.unwrap(),
                update.channels.unwrap(),
            );
            let check = self
                .store
                .check_dai_site_creation(CUSTOMER, name, sensors, channels);
            assert_eq!(self.dump(), before);
            let written = self
                .dai()
                .create_site(CUSTOMER, name, sensors, channels, &now);
            (check, written)
        };
        let check = check.unwrap();
        let written = match written {
            Ok(written) => written,
            Err(err) => {
                assert_eq!(
                    dai_error(&err),
                    &DaiConfigError::PoliciesLoseSensors {
                        policies: check.blocking.clone(),
                    }
                );
                assert_ne!(check.blocking, []);
                assert_eq!(self.dump(), before);
                return (check, None);
            }
        };
        assert_eq!(check.blocking, []);
        let effective = next_boundary(now).unwrap();
        let expected: Vec<_> = policies
            .into_iter()
            .map(|mut policy| {
                if let Some(follows) = check.following.iter().find(|p| p.id == policy.id) {
                    policy.site = match &follows.site {
                        DaiFollowedSite::Stored(site) => site.clone(),
                        DaiFollowedSite::Created => written.clone(),
                    };
                    policy
                        .site_history
                        .retain(|row| row.effective_time != effective);
                    policy.site_history.push(PolicySite {
                        effective_time: effective,
                        site: policy.site.clone(),
                    });
                }
                policy
            })
            .collect();
        assert_eq!(self.policies(), expected);
        (check, Some(written))
    }

    /// Makes a site write that no policy blocks, as
    /// [`site_write`](Self::site_write) does, and returns what it does.
    fn site_written(&self, token: &str, update: &DaiSiteUpdate<'_>, now: i64) -> DaiSiteWriteCheck {
        let (check, written) = self.site_write(Some(token), update, now);
        assert!(written.is_some(), "blocked: {check:?}");
        check
    }
}

// ---- Policy saves ----

#[test]
fn a_new_policy_gets_the_only_site_its_sensors_and_channels_are_in() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // A channel listed in the site of its own sensor is in no other site.
    let seoul = f
        .create_with("Seoul", &[A], &[channel(A, P0, None)], at(0, 0))
        .unwrap();
    for (name, sensors, given, site) in [
        ("default", vec![B, C, "unknown"], None, &default),
        ("seoul", vec![A], None, &seoul),
        ("given", vec![A], Some(seoul.as_str()), &seoul),
    ] {
        let id = f.save(name, &sensors, given).unwrap();
        let policy = f.policy(id);
        assert_eq!(&policy.site, site);
        assert_eq!(policy.site_history, rows(&[(i64::MIN, site)]));
    }
    // Two sensors in two sites, neither of which has both.
    let before = f.dump();
    let err = f.save("two", &[B, A, C], None).unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::SiteRequired {
            customer_id: CUSTOMER,
            sites: groups(&[(&seoul, &[A]), (&default, &[B, C])]),
        }
    );
    for (site, outside) in [(&seoul, vec![B, C]), (&default, vec![A])] {
        let err = f.save("two", &[B, A, C], Some(site)).unwrap_err();
        assert_eq!(
            policy_error(&err),
            &TimeSeriesGenerationPolicyError::SensorsNotInSite {
                customer_id: CUSTOMER,
                site: site.clone(),
                sensors: names(&outside),
            }
        );
    }
    assert_eq!(f.dump(), before);
}

#[test]
fn a_policy_over_several_sites_is_accepted_with_a_site_that_has_each_sensor() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // B is in Seoul, and A, in the default site, has a channel there.
    let seoul = f
        .create_with(
            "Seoul",
            &[B],
            &[channel(A, P0, Some(1)), channel(A, P1, None)],
            at(0, 0),
        )
        .unwrap();
    for (sensors, sites) in [
        (vec![A], groups(&[(&default, &[A]), (&seoul, &[A])])),
        (vec![A, B], groups(&[(&default, &[A]), (&seoul, &[A, B])])),
    ] {
        let err = f.save("p", &sensors, None).unwrap_err();
        assert_eq!(
            policy_error(&err),
            &TimeSeriesGenerationPolicyError::SiteRequired {
                customer_id: CUSTOMER,
                sites,
            }
        );
    }
    for (name, sensors, site) in [
        ("rest of A", vec![A], &default),
        ("channels of A", vec![A], &seoul),
        ("both", vec![A, B], &seoul),
    ] {
        let id = f.save(name, &sensors, Some(site)).unwrap();
        assert_eq!(&f.policy(id).site, site);
    }
    let err = f.save("p", &[A, B, C], Some(&seoul)).unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::SensorsNotInSite {
            customer_id: CUSTOMER,
            site: seoul,
            sensors: names(&[C]),
        }
    );
}

#[test]
fn a_site_that_is_not_the_customers_is_refused() {
    let f = setup();
    let other = f.store.ensure_default_site(OTHER_CUSTOMER).unwrap();
    for with_site in [false, true] {
        if with_site {
            f.store.ensure_default_site(CUSTOMER).unwrap();
        }
        let before = f.dump();
        for site in ["", "nosuch00", &other] {
            let err = f.save("p", &[A], Some(site)).unwrap_err();
            assert_eq!(
                policy_error(&err),
                &TimeSeriesGenerationPolicyError::UnknownSite {
                    customer_id: CUSTOMER,
                    site: site.to_string(),
                }
            );
        }
        // Not even the default site is stored.
        assert_eq!(f.dump(), before);
    }
}

#[test]
fn a_policy_and_the_default_site_are_stored_together_or_not_at_all() {
    let f = setup();
    assert_eq!(f.store.dai_sites(CUSTOMER).unwrap(), []);
    let id = f.save("p", &[A, "unknown"], None).unwrap();
    let sites = f.store.dai_sites(CUSTOMER).unwrap();
    let [site] = &sites[..] else {
        panic!("not one site: {sites:?}");
    };
    assert!(site.is_default);
    assert_eq!(f.policy(id).site, site.token);
    // A refusal after the site is found, here of the name.
    let before = f.dump();
    let mut taken = policy("p", &[D]);
    taken.customer_id = OTHER_CUSTOMER;
    let err = f.insert_policy(taken).unwrap_err();
    assert!(matches!(
        policy_error(&err),
        TimeSeriesGenerationPolicyError::NameTaken { .. }
    ));
    assert_eq!(f.dump(), before);
    assert_eq!(f.store.dai_sites(OTHER_CUSTOMER).unwrap(), []);
}

#[test]
fn a_policy_is_saved_by_the_scheduled_sites() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // The move is saved for a boundary that is still far away, so that every
    // save below comes before it.
    let later = i64::MAX / 2;
    let seoul = f.create("Seoul", &[A], later).unwrap();
    assert_eq!(f.site_at(A, later), default);
    let err = f.save("old", &[A], Some(&default)).unwrap_err();
    assert!(matches!(
        policy_error(&err),
        TimeSeriesGenerationPolicyError::SensorsNotInSite { .. }
    ));
    for (name, site) in [("found", None), ("given", Some(seoul.as_str()))] {
        let id = f.save(name, &[A], site).unwrap();
        assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &seoul)]));
    }
}

#[test]
fn a_draft_update_replaces_or_keeps_the_site_and_its_history() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    // The draft follows A to Seoul, where another channel of it is.
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    let busan = f
        .create_with("Busan", &[C], &[channel(A, P0, None)], at(1, 0))
        .unwrap();
    let followed = rows(&[(i64::MIN, &default), (at(5, 0), &seoul)]);
    assert_eq!(f.policy(id).site_history, followed);

    // Another field, the same site given, and the same sensors keep it.
    f.change(id, |new| new.utc_offset = 3600).unwrap();
    f.change(id, |new| {
        new.name = "renamed".to_string();
        new.site = Some(seoul.clone());
    })
    .unwrap();
    f.change(id, |new| new.sensors = names(&[A])).unwrap();
    let policy = f.policy(id);
    assert_eq!(
        (policy.name.as_str(), policy.utc_offset, &policy.site),
        ("renamed", 3600, &seoul)
    );
    assert_eq!(policy.site_history, followed);

    // Another site replaces the history, and so do other sensors.
    f.change(id, |new| new.site = Some(busan.clone())).unwrap();
    assert_eq!(f.policy(id).site, busan);
    assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &busan)]));
    f.change(id, |new| new.sensors = names(&[B])).unwrap();
    assert_eq!(f.policy(id).site, default);
    assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &default)]));
    f.change(id, |new| {
        new.sensors = names(&[C, A]);
        new.site = Some(busan.clone());
    })
    .unwrap();
    assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &busan)]));

    // The same sensors in another order count the same, so that the update
    // needs no site although they are in several.
    f.change(id, |new| new.sensors = names(&[A, C])).unwrap();
    assert_eq!(f.policy(id).sensors, names(&[A, C]));
    assert_eq!(f.policy(id).site, busan);

    // Refusals.
    let before = f.dump();
    let err = f
        .change(id, |new| new.sensors = names(&[A, B]))
        .unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::SiteRequired {
            customer_id: CUSTOMER,
            sites: groups(&[(&default, &[B]), (&seoul, &[A]), (&busan, &[A])]),
        }
    );
    let err = f
        .change(id, |new| new.site = Some(seoul.clone()))
        .unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::SensorsNotInSite {
            customer_id: CUSTOMER,
            site: seoul.clone(),
            sensors: names(&[C]),
        }
    );
    // An old value that gives the site is compared with it.
    let mut old = TimeSeriesGenerationPolicyUpdate::from(f.policy(id));
    assert_eq!(old.site.as_ref(), Some(&busan));
    let new = old.clone();
    old.site = Some(seoul);
    let mut table = f.store.time_series_generation_policy_map();
    let err = table.update(id, &old, &new).unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::Changed { id }
    );
    assert_eq!(f.dump(), before);
}

#[test]
fn the_history_of_a_draft_that_followed_restarts_with_its_sensors() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    let seoul = f.create("Seoul", &[A, B], at(1, 0)).unwrap();
    assert_eq!(f.policy(id).site_history.len(), 2);
    // The site stays the same, but not what is counted there.
    f.change(id, |new| new.sensors = names(&[A, B])).unwrap();
    assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &seoul)]));
}

#[test]
fn the_site_of_a_fixed_policy_cannot_be_updated() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    let seoul = f
        .create_with("Seoul", &[], &[channel(A, P0, None)], at(0, 0))
        .unwrap();
    f.store.time_series_generation_policy_map().fix(id).unwrap();
    let before = f.dump();
    let err = f
        .change(id, |new| new.site = Some(seoul.clone()))
        .unwrap_err();
    assert_eq!(
        policy_error(&err),
        &TimeSeriesGenerationPolicyError::SpecFixed { id }
    );
    assert_eq!(f.dump(), before);
    let mut expected = f.policy(id);
    for (name, site) in [("without", None), ("current", Some(default))] {
        f.change(id, |new| {
            new.name = name.to_string();
            new.site = site;
        })
        .unwrap();
        expected.name = name.to_string();
        assert_eq!(f.policy(id), expected);
    }
}

#[test]
fn sites_and_histories_are_read_after_a_reopen() {
    let f = setup();
    let id = f.save("p", &[A], None).unwrap();
    f.create("Seoul", &[A], at(1, 0)).unwrap();
    let expected = f.policy(id);
    assert_eq!(expected.site_history.len(), 2);
    let Fixture {
        store,
        _permit,
        _dirs: dirs,
    } = f;
    drop(store);
    let store = Store::new(dirs.0.path(), dirs.1.path(), None).unwrap();
    assert_eq!(
        store
            .time_series_generation_policy_map()
            .get_by_id(id)
            .unwrap(),
        Some(expected)
    );
}

#[test]
fn deleting_the_policies_of_a_customer_deletes_their_histories() {
    let f = setup();
    let id = f.save("p", &[A], None).unwrap();
    let mut other = policy("other", &[D]);
    other.customer_id = OTHER_CUSTOMER;
    let other = f.insert_policy(other).unwrap();
    f.create("Seoul", &[A], at(1, 0)).unwrap();
    let kept = f.policy(other);
    let table = f.store.time_series_generation_policy_map();
    assert_eq!(table.remove_customer_policies(CUSTOMER).unwrap(), [id]);
    assert_eq!(f.policies(), [kept]);
}

#[test]
fn network_policies_use_the_site_rules_and_follow_site_changes() {
    for t in time_series_types()
        .iter()
        .filter(|t| t.group_by_unit == GroupByUnit::OwnedNetwork)
    {
        let f = setup();
        let default = f.store.ensure_default_site(CUSTOMER).unwrap();
        let seoul = f
            .create_with("Seoul", &[B], &[channel(A, P0, None)], at(0, 0))
            .unwrap();
        let new = |name: &str, site: Option<&str>| NewTimeSeriesGenerationPolicy {
            raw_event_kind: t.raw_event_kind,
            measure: t.measure,
            group_by: Some(t.group_by),
            group_by_unit: t.group_by_unit,
            counterpart_scope: t.counterpart_scope,
            slot_size: t.slot_size,
            window_size: t.window_size,
            time_series_type: Some(TimeSeriesTypeRef {
                id: t.id.to_string(),
                version: t.version,
            }),
            site: site.map(str::to_string),
            ..typed_policy(&f, name, &[A])
        };
        // A has both a channel in Seoul and records in the default site.
        let expected = TimeSeriesGenerationPolicyError::SiteRequired {
            customer_id: CUSTOMER,
            sites: groups(&[(&default, &[A]), (&seoul, &[A])]),
        };
        assert_eq!(
            policy_error(&f.insert_policy(new("missing", None)).unwrap_err()),
            &expected
        );
        let id = f.insert_policy(new("given", Some(&default))).unwrap();
        assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &default)]));
        assert_eq!(
            policy_error(&f.change(id, |u| u.sensors = names(&[A, B])).unwrap_err()),
            &TimeSeriesGenerationPolicyError::SiteRequired {
                customer_id: CUSTOMER,
                sites: groups(&[(&default, &[A]), (&seoul, &[A, B])]),
            }
        );
        f.change(id, |u| u.site = Some(seoul.clone())).unwrap();
        assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &seoul)]));
        // Bring all of A's records into Seoul, then move them together.
        let sensors = names(&[A, B]);
        let check = f.site_written(&seoul, &sensors_only(&sensors), at(1, 0));
        assert_eq!(check.count_changing, [(id, "given".to_string())]);
        f.store.time_series_generation_policy_map().fix(id).unwrap();
        let sensors = names(&[B]);
        let check = f.site_written(&seoul, &both(&sensors, &[]), at(2, 0));
        assert_eq!(check.following, [following(id, "given", stored(&default))]);
        assert_eq!(
            f.policy(id).site_history,
            rows(&[(i64::MIN, &seoul), (at(5, 0), &default)])
        );
    }
}

// ---- Site writes ----

#[test]
fn a_policy_follows_its_only_sensor() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    // Directly, to a site being created.
    let sensors = names(&[A]);
    let create = DaiSiteUpdate {
        name: Some("Seoul"),
        ..both(&sensors, &[])
    };
    let (check, seoul) = f.site_write(None, &create, at(1, 0));
    let seoul = seoul.unwrap();
    assert_eq!(
        check,
        DaiSiteWriteCheck {
            following: vec![following(id, "p", DaiFollowedSite::Created)],
            ..DaiSiteWriteCheck::default()
        }
    );
    assert_eq!(
        f.policy(id).site_history,
        rows(&[(i64::MIN, &default), (at(5, 0), &seoul)])
    );
    // In two saves through the default site, both before 12:15.
    let busan = f.create("Busan", &[], at(10, 0)).unwrap();
    let check = f.site_written(&seoul, &sensors_only(&[]), at(11, 0));
    assert_eq!(check.following, [following(id, "p", stored(&default))]);
    let check = f.site_written(&busan, &sensors_only(&sensors), at(12, 0));
    assert_eq!(check.following, [following(id, "p", stored(&busan))]);
    let expected = rows(&[
        (i64::MIN, &default),
        (at(5, 0), &seoul),
        (at(15, 0), &busan),
    ]);
    assert_eq!(f.policy(id).site_history, expected);
    // The policy's sites are those its sensor has at each time.
    for PolicySite {
        effective_time,
        site,
    } in &expected
    {
        assert_eq!(&f.site_at(A, *effective_time), site);
    }
    // Back before the boundary: the row stays, with the old site.
    f.site_written(&seoul, &sensors_only(&sensors), at(13, 0));
    assert_eq!(
        f.policy(id).site_history,
        rows(&[
            (i64::MIN, &default),
            (at(5, 0), &seoul),
            (at(15, 0), &seoul)
        ])
    );
}

#[test]
fn a_policy_blocks_the_move_of_one_of_its_sensors_and_follows_both() {
    let f = setup();
    let seoul = f.create("Seoul", &[A, B], at(0, 0)).unwrap();
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    let id = f.save("p", &[A, B], None).unwrap();
    let (check, written) = f.site_write(Some(&busan), &sensors_only(&names(&[A])), at(10, 0));
    assert_eq!(written, None);
    assert_eq!(check.blocking, [(id, "p".to_string())]);
    let check = f.site_written(&busan, &sensors_only(&names(&[A, B])), at(10, 0));
    assert_eq!(check.following, [following(id, "p", stored(&busan))]);
    assert_eq!(f.stored(&seoul).sensors, names(&[]));
}

#[test]
fn a_policy_of_a_listed_channel_follows_it_and_is_not_widened_to_the_sensor() {
    let f = setup();
    let listed = [channel(A, P0, Some(5))];
    let seoul = f.create_with("Seoul", &[], &listed, at(0, 0)).unwrap();
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    let id = f.save("p", &[A], Some(&seoul)).unwrap();
    // Back to the site of its sensor, where the rest of A would be counted.
    let (check, written) = f.site_write(Some(&seoul), &channels_only(&[]), at(10, 0));
    assert_eq!(written, None);
    assert_eq!(check.blocking, [(id, "p".to_string())]);
    // Straight to another site.
    let check = f.site_written(&busan, &channels_only(&listed), at(10, 0));
    assert_eq!(check.following, [following(id, "p", stored(&busan))]);
    // The default site can list it as well, but has the rest of A.
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let (check, written) = f.site_write(Some(&default), &channels_only(&listed), at(10, 0));
    assert_eq!(written, None);
    assert_eq!(check.blocking, [(id, "p".to_string())]);
}

#[test]
fn listing_a_channel_elsewhere_changes_what_a_policy_counts() {
    let f = setup();
    let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    let before = f.policy(id);
    let changes = DaiSiteWriteCheck {
        count_changing: vec![(id, "p".to_string())],
        ..DaiSiteWriteCheck::default()
    };
    let listed = [channel(A, P0, None)];
    for channels in [&listed[..], &[]] {
        assert_eq!(
            f.site_written(&seoul, &channels_only(channels), at(10, 0)),
            changes
        );
    }
    assert_eq!(f.policy(id), before);
    // Listing it in the site of its sensor changes nothing.
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    assert_eq!(
        f.site_written(&default, &channels_only(&listed), at(10, 0)),
        DaiSiteWriteCheck::default()
    );
}

#[test]
fn a_policy_follows_a_sensor_whose_listed_channel_stays() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[A], at(0, 0)).unwrap();
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    f.set_channels(&default, &[channel(A, P0, None)], at(0, 0))
        .unwrap();
    let id = f.save("p", &[A], Some(&seoul)).unwrap();
    let check = f.site_written(&busan, &sensors_only(&names(&[A])), at(10, 0));
    assert_eq!(check.following, [following(id, "p", stored(&busan))]);
}

#[test]
fn a_moved_sensor_is_followed_only_with_the_same_channels() {
    let f = setup();
    let (listed, unlisted) = (channel(A, P0, Some(1)), channel(A, P1, None));
    let seoul = f.create("Seoul", &[A], at(0, 0)).unwrap();
    let busan = f
        .create_with("Busan", &[], std::slice::from_ref(&listed), at(0, 0))
        .unwrap();
    let rest = f.save("rest", &[A], Some(&seoul)).unwrap();
    let one = f.save("one", &[A], Some(&busan)).unwrap();
    let sensors = names(&[A]);
    // Busan would have the channel together with the rest of A, whether it
    // still lists the channel or not.
    for channels in [std::slice::from_ref(&listed), &[]] {
        let (check, written) = f.site_write(Some(&busan), &both(&sensors, channels), at(10, 0));
        assert_eq!(written, None);
        assert_eq!(
            check,
            DaiSiteWriteCheck {
                following: Vec::new(),
                count_changing: vec![(one, "one".to_string())],
                blocking: vec![(rest, "rest".to_string())],
            }
        );
    }
    // A channel newly listed in the site the sensor moves to was among those
    // counted, and one listed elsewhere was not.
    let daegu = f.create("Daegu", &[], at(10, 0)).unwrap();
    let check = f.site_written(
        &daegu,
        &both(&sensors, std::slice::from_ref(&unlisted)),
        at(10, 0),
    );
    assert_eq!(
        check,
        DaiSiteWriteCheck {
            following: vec![following(rest, "rest", stored(&daegu))],
            ..DaiSiteWriteCheck::default()
        }
    );
    // Leaving that channel behind, the sensor takes less with it.
    let check = f.site_written(&seoul, &sensors_only(&sensors), at(10, 0));
    assert_eq!(check.following, []);
    assert_eq!(check.count_changing, [(rest, "rest".to_string())]);
}

#[test]
fn a_policy_follows_its_sensor_even_if_it_could_stay() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let listed = [channel(A, P0, None)];
    let seoul = f.create("Seoul", &[A], at(0, 0)).unwrap();
    f.create_with("Busan", &[], &listed, at(0, 0)).unwrap();
    let id = f.save("p", &[A], Some(&seoul)).unwrap();
    let check = f.site_written(&seoul, &both(&[], &listed), at(10, 0));
    assert_eq!(
        check,
        DaiSiteWriteCheck {
            following: vec![following(id, "p", stored(&default))],
            ..DaiSiteWriteCheck::default()
        }
    );
}

#[test]
fn a_policy_follows_a_sensor_and_a_channel_moved_together() {
    let f = setup();
    let listed = [channel(B, P0, Some(7))];
    let seoul = f.create_with("Seoul", &[A], &listed, at(0, 0)).unwrap();
    let busan = f.create("Busan", &[], at(0, 0)).unwrap();
    let id = f.save("p", &[A, B], Some(&seoul)).unwrap();
    let sensors = names(&[A]);
    for update in [sensors_only(&sensors), channels_only(&listed)] {
        let (check, written) = f.site_write(Some(&busan), &update, at(10, 0));
        assert_eq!(written, None);
        assert_eq!(check.blocking, [(id, "p".to_string())]);
    }
    let check = f.site_written(&busan, &both(&sensors, &listed), at(10, 0));
    assert_eq!(check.following, [following(id, "p", stored(&busan))]);
}

#[test]
fn one_write_treats_each_policy_by_its_own_rule() {
    let f = setup();
    let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
    // Not in the order of their names.
    f.save("w unchanged", &[C], None).unwrap();
    let follows = f.save("z follows", &[A], None).unwrap();
    let blocks = f.save("y blocks", &[A, B], None).unwrap();
    let changes = f.save("x changes", &[B], None).unwrap();
    let second = f.save("a follows", &[A], None).unwrap();
    let mut other = policy("other customer", &[D, A]);
    other.customer_id = OTHER_CUSTOMER;
    f.insert_policy(other).unwrap();
    // The state of a fixed policy that follows stays, with its assignee and
    // Data Store.
    let table = f.store.time_series_generation_policy_map();
    table.assign(follows, Some(&generator(&f)), true).unwrap();

    let (sensors, channels) = (names(&[A]), [channel(B, P0, None)]);
    let update = both(&sensors, &channels);
    let mut expected = DaiSiteWriteCheck {
        following: vec![
            following(follows, "z follows", stored(&seoul)),
            following(second, "a follows", stored(&seoul)),
        ],
        count_changing: vec![(changes, "x changes".to_string())],
        blocking: vec![(blocks, "y blocks".to_string())],
    };
    let epochs = f.epochs(&[A, B, C]);
    let (check, written) = f.site_write(Some(&seoul), &update, at(10, 0));
    assert_eq!((check, written), (expected.clone(), None));
    assert_eq!(f.epochs(&[A, B, C]), epochs);

    table.remove_unused(blocks).unwrap();
    expected.blocking.clear();
    let (check, written) = f.site_write(Some(&seoul), &update, at(10, 0));
    assert_eq!((check, written), (expected, Some(seoul.clone())));
    let fixed = f.policy(follows);
    assert_eq!(fixed.site, seoul);
    assert_eq!(fixed.state, PolicyState::Fixed);
    assert_eq!(fixed.assignee, Some(generator(&f)));
}

#[test]
fn a_check_returns_the_refusals_of_the_write() {
    let f = setup();
    let assert_same = |check: Result<DaiSiteWriteCheck>, write: anyhow::Error| {
        assert_eq!(dai_error(&check.unwrap_err()), dai_error(&write));
    };
    // A customer without a stored site keeps having none.
    let before = f.dump();
    let store = &f.store;
    assert_eq!(
        store
            .check_dai_site_creation(CUSTOMER, "Seoul", &names(&[A]), &[])
            .unwrap(),
        DaiSiteWriteCheck::default()
    );
    assert_eq!(f.dump(), before);

    let default = store.ensure_default_site(CUSTOMER).unwrap();
    f.create("Seoul", &[A], at(0, 0)).unwrap();
    let before = f.dump();
    let no_port = [channel(A, "", None)];
    for (name, sensors, channels) in [
        ("a|b", names(&[]), &[][..]),
        ("Seoul", names(&[]), &[]),
        ("Busan", names(&[B, B]), &[]),
        ("Busan", names(&[D]), &[]),
        ("Busan", names(&[]), &no_port),
    ] {
        assert_same(
            store.check_dai_site_creation(CUSTOMER, name, &sensors, channels),
            store
                .create_dai_site(CUSTOMER, name, &sensors, channels)
                .unwrap_err(),
        );
    }
    let sensors = names(&[B]);
    for token in [default.as_str(), "nosuch00"] {
        let update = sensors_only(&sensors);
        assert_same(
            store.check_dai_site_update(CUSTOMER, token, &update),
            store.update_dai_site(CUSTOMER, token, &update).unwrap_err(),
        );
    }
    assert_eq!(f.dump(), before);
}

// ---- Removing a site ----

#[test]
fn a_site_a_policy_has_now_or_later_is_not_removed() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[A], at(1, 0)).unwrap();
    // The policy is in Seoul from the beginning, though A never was.
    let id = f.save("p", &[A], None).unwrap();
    f.site_written(&seoul, &sensors_only(&[]), at(2, 0));
    assert_eq!(
        f.policy(id).site_history,
        rows(&[(i64::MIN, &seoul), (at(5, 0), &default)])
    );
    let before = f.dump();
    let err = f
        .dai()
        .remove_site(CUSTOMER, &seoul, &at(4, 59))
        .unwrap_err();
    assert_eq!(
        dai_error(&err),
        &DaiConfigError::SiteHasPolicies {
            token: seoul.clone(),
            policies: vec![(id, "p".to_string())],
        }
    );
    assert_eq!(f.dump(), before);
    f.dai().remove_site(CUSTOMER, &seoul, &at(5, 0)).unwrap();
    // The policy keeps the row of the removed site.
    assert_eq!(f.policy(id).site_history.len(), 2);
}

#[test]
fn the_row_in_effect_and_later_ones_name_the_sites_a_policy_has() {
    let f = setup();
    let id = f.save("p", &[A], None).unwrap();
    let mut policy = f.policy(id);
    policy.site_history = rows(&[(i64::MIN, "a"), (at(5, 0), "b"), (at(10, 0), "c")]);
    let sites = |now| ["a", "b", "c"].map(|site| policy.has_site_from(site, now));
    assert_eq!(sites(i64::MIN), [true, true, true]);
    assert_eq!(sites(at(4, 59)), [true, true, true]);
    assert_eq!(sites(at(5, 0)), [false, true, true]);
    assert_eq!(sites(at(10, 0)), [false, false, true]);
}

// ---- Concurrent writes ----

/// A write of the policy of an id that races a site write that moves it.
type PolicyWrite = fn(&OptimisticTransactionDB, u32);

fn open_policies(db: &OptimisticTransactionDB) -> IndexedTable<'_, TimeSeriesGenerationPolicy> {
    IndexedTable::<TimeSeriesGenerationPolicy>::open(db).unwrap()
}

fn rename(db: &OptimisticTransactionDB, id: u32) {
    let mut table = open_policies(db);
    let mut old = TimeSeriesGenerationPolicyUpdate::from(table.get_by_id(id).unwrap().unwrap());
    old.site = None;
    let mut new = old.clone();
    new.name = "renamed".to_string();
    table.update(id, &old, &new).unwrap();
}

fn unassign(db: &OptimisticTransactionDB, id: u32) {
    open_policies(db).assign(id, None, false).unwrap();
}

fn delete(db: &OptimisticTransactionDB, id: u32) {
    open_policies(db).remove_unused(id).unwrap();
}

/// Makes a policy of A, assigned and so fixed, and a site to move A to.
fn assigned_policy(f: &Fixture) -> (u32, String) {
    let id = f.save("p", &[A], None).unwrap();
    f.store
        .time_series_generation_policy_map()
        .assign(id, Some(&generator(f)), true)
        .unwrap();
    (id, f.create("Seoul", &[], at(0, 0)).unwrap())
}

fn move_a(db: &OptimisticTransactionDB, token: &str) {
    Dai::open(db)
        .unwrap()
        .update_site(CUSTOMER, token, &sensors_only(&names(&[A])), &at(10, 0))
        .unwrap();
}

/// What [`assigned_policy`] is after both a site write moved it to `site` and
/// `change` was made.
fn moved_and(
    f: &Fixture,
    id: u32,
    site: &str,
    change: PolicyWrite,
) -> Option<TimeSeriesGenerationPolicy> {
    let mut policy = f.policy(id);
    policy.site_history.push(PolicySite {
        effective_time: at(15, 0),
        site: site.to_string(),
    });
    policy.site = site.to_string();
    if std::ptr::fn_addr_eq(change, rename as PolicyWrite) {
        policy.name = "renamed".to_string();
    } else if std::ptr::fn_addr_eq(change, unassign as PolicyWrite) {
        policy.assignee = None;
    } else {
        return None;
    }
    Some(policy)
}

#[test]
fn a_site_write_keeps_what_a_concurrent_policy_write_did() {
    for change in [rename as PolicyWrite, unassign, delete] {
        let f = setup();
        let (id, seoul) = assigned_policy(&f);
        let expected = moved_and(&f, id, &seoul, change);
        // The policy write commits after the site write has read and written
        // the policy, and before it commits.
        set_before_commit_hook(Box::new(move |db| change(db, id)));
        move_a(f.db(), &seoul);
        assert_eq!(f.policies(), Vec::from_iter(expected));
        assert_eq!(f.stored(&seoul).sensors, names(&[A]));
    }
}

#[test]
fn a_site_write_moves_a_policy_as_it_is_after_the_judgement() {
    for change in [rename as PolicyWrite, unassign, delete] {
        let f = setup();
        let (id, seoul) = assigned_policy(&f);
        let expected = moved_and(&f, id, &seoul, change);
        // The policy write commits after the site write has judged the policy,
        // and before it reads it again to move it.
        set_after_checks_hook(Box::new(move |db| change(db, id)));
        move_a(f.db(), &seoul);
        assert_eq!(f.policies(), Vec::from_iter(expected));
        assert_eq!(f.stored(&seoul).sensors, names(&[A]));
    }
}

#[test]
fn a_policy_write_keeps_what_a_concurrent_site_write_did() {
    for change in [rename as PolicyWrite, unassign, delete] {
        let f = setup();
        let (id, seoul) = assigned_policy(&f);
        let expected = moved_and(&f, id, &seoul, change);
        let token = seoul.clone();
        set_hook(HookPoint::PolicyCommit, move |db| move_a(db, &token));
        change(f.db(), id);
        assert_eq!(f.policies(), Vec::from_iter(expected));
        assert_eq!(f.stored(&seoul).sensors, names(&[A]));
    }
}

#[test]
fn a_site_write_and_a_concurrent_creation_agree_on_the_site() {
    // The creation commits first, and the policy follows.
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
    set_before_commit_hook(Box::new(|db| {
        open_policies(db).insert(policy("p", &[A])).unwrap();
    }));
    move_a(f.db(), &seoul);
    let [created] = &f.policies()[..] else {
        panic!("not one policy");
    };
    assert_eq!(
        created.site_history,
        rows(&[(i64::MIN, &default), (at(15, 0), &seoul)])
    );
    drop(f);

    // The site write commits first, and the policy is created in the new site.
    let f = setup();
    let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
    let token = seoul.clone();
    set_hook(HookPoint::PolicyCommit, move |db| move_a(db, &token));
    let id = f.save("p", &[A], None).unwrap();
    assert_eq!(f.policy(id).site_history, rows(&[(i64::MIN, &seoul)]));
}

#[test]
fn a_draft_update_that_gives_no_site_keeps_the_one_a_concurrent_site_write_gave() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
    let id = f.save("p", &[A], None).unwrap();
    let token = seoul.clone();
    set_after_checks_hook(Box::new(move |db| move_a(db, &token)));
    f.change(id, |new| new.utc_offset = 3600).unwrap();
    let policy = f.policy(id);
    assert_eq!(policy.utc_offset, 3600);
    assert_eq!(
        policy.site_history,
        rows(&[(i64::MIN, &default), (at(15, 0), &seoul)])
    );
}

#[test]
fn a_refusal_and_a_check_are_of_a_state_no_other_write_changed_meanwhile() {
    // The policy blocks the move of A alone, until its other sensor is taken
    // off it right after the policies are judged.
    for only_check in [true, false] {
        let f = setup();
        let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
        let id = f.save("p", &[A, B], None).unwrap();
        set_after_checks_hook(Box::new(move |db| {
            let mut table = open_policies(db);
            let old = TimeSeriesGenerationPolicyUpdate::from(table.get_by_id(id).unwrap().unwrap());
            let mut new = old.clone();
            new.sensors = names(&[A]);
            table.update(id, &old, &new).unwrap();
        }));
        if only_check {
            let check = f
                .store
                .check_dai_site_update(CUSTOMER, &seoul, &sensors_only(&names(&[A])))
                .unwrap();
            assert_eq!(check.blocking, []);
            assert_eq!(check.following, [following(id, "p", stored(&seoul))]);
        } else {
            move_a(f.db(), &seoul);
            assert_eq!(f.policy(id).site, seoul);
        }
    }
}

#[test]
fn an_assignment_that_races_a_site_write_is_kept() {
    for race in 0..4 {
        for fixed in [false, true] {
            let f = setup();
            let id = f.save("p", &[A], None).unwrap();
            if fixed {
                open_policies(f.db()).fix(id).unwrap();
            }
            let seoul = f.create("Seoul", &[], at(0, 0)).unwrap();
            let assignee = generator(&f);
            let mut expected = f.policy(id);
            assert_eq!(expected.assignee, None);
            expected.site_history.push(PolicySite {
                effective_time: at(15, 0),
                site: seoul.clone(),
            });
            expected.site.clone_from(&seoul);
            expected.state = PolicyState::Fixed;
            expected.assignee = Some(assignee.clone());
            let assign = move |db: &OptimisticTransactionDB| {
                open_policies(db).assign(id, Some(&assignee), true).unwrap();
            };
            match race {
                // The assignment commits after the site write has written the
                // policy, and before it commits.
                0 => {
                    set_before_commit_hook(Box::new(assign));
                    move_a(f.db(), &seoul);
                }
                // It commits after the site write has judged the policy, and
                // before it reads it again to move it.
                1 => {
                    set_after_checks_hook(Box::new(assign));
                    move_a(f.db(), &seoul);
                }
                // The site write commits after the assignment has read the
                // policy, and before it writes it or before it commits.
                _ => {
                    let points = [HookPoint::PolicyUses, HookPoint::PolicyCommit];
                    let token = seoul.clone();
                    set_hook(points[race - 2], move |db| move_a(db, &token));
                    assign(f.db());
                }
            }
            assert_eq!(f.policies(), [expected], "race {race}, fixed {fixed}");
            assert_eq!(f.stored(&seoul).sensors, names(&[A]));
        }
    }
}

#[test]
fn marked_sensors_cannot_be_named_by_new_sites_or_assigned_policies() {
    let f = setup();
    f.dai()
        .write(|tx| {
            f.store
                .sensor_customers_map()
                .mark_sensor(tx, A, Some(at(0, 0)))
        })
        .unwrap();
    let error = f.create("marked", &[A], at(1, 0)).unwrap_err();
    assert_eq!(
        dai_error(&error),
        &DaiConfigError::NotSensorOfCustomer {
            sensor: A.to_string(),
        }
    );
    f.create("unmarked", &[B], at(1, 0)).unwrap();
    let marked = f.save("marked", &[A], None).unwrap();
    let error = f
        .store
        .time_series_generation_policy_map()
        .assign(marked, Some(&generator(&f)), true)
        .unwrap_err();
    assert_eq!(
        policy_error(&error),
        &TimeSeriesGenerationPolicyError::NotSensorOfCustomer {
            id: marked,
            sensor: A.to_string(),
            customer_id: CUSTOMER,
        }
    );
    let unmarked = f.save("unmarked", &[B], None).unwrap();
    f.store
        .time_series_generation_policy_map()
        .assign(unmarked, Some(&generator(&f)), true)
        .unwrap();
}
