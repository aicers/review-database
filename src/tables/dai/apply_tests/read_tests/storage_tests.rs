//! Tests of the reads that leave storage sensors out: the evidence gap, the
//! active query targets and the collection status.

use super::channel_tests::{channel, move_a_away, outcome, query};
use super::*;
use crate::{DaiCollectionStatus, NodeUpdate, SensorRole, sensor_role};

pub(super) const INTEGRATED: &str = r#"role = "integrated""#;
pub(super) const STORAGE: &str = r#"role = "storage""#;

/// Gives the node named `name` one sensor agent for each of `configs`, its
/// applied configuration.
pub(super) fn set_agents(f: &Fixture, name: &str, configs: &[&str]) {
    let mut nodes = f.store.node_map();
    let old = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap();
    let mut new = old.clone();
    new.agents = configs
        .iter()
        .enumerate()
        .map(|(index, config)| {
            let mut agent = agent(&format!("piglet{index}"), AgentKind::Sensor);
            agent.node_id = old.id;
            agent.config = Some((*config).to_string().try_into().unwrap());
            agent
        })
        .collect();
    let id = old.id;
    nodes
        .update(id, &NodeUpdate::from(old), &NodeUpdate::from(new))
        .unwrap();
}

/// What the reads answer about 10.0.0.1 at the time 12:20 at `site`.
#[derive(Debug, PartialEq)]
struct Answers {
    resolved: DaiResolveAnswer,
    /// Resolved at the site of A, which the item names, or refused if a channel
    /// of A is in another site.
    named: Result<DaiResolveAnswer, DaiResolveItemError>,
    targets: Vec<IpAddr>,
    status: DaiCollectionStatus,
    sites_in_use: crate::DaiSitesInUse,
}

impl Answers {
    fn read(f: &Fixture, site: &str) -> Self {
        Self {
            resolved: answer(f, at(Some(site), "10.0.0.1", m(20))),
            named: outcome(f, with_sensors(at(None, "10.0.0.1", m(20)), &[A])),
            targets: f
                .store
                .dai_active_query_targets(CUSTOMER, site, NOW, 10)
                .unwrap(),
            status: f.store.dai_collection_status(CUSTOMER, NOW).unwrap(),
            sites_in_use: f.store.dai_sites_in_use(CUSTOMER).unwrap(),
        }
    }

    /// The sensors of the causes of the evidence gap.
    fn gap_sensors(&self) -> Vec<&str> {
        let causes = &self.resolved.explanation.as_ref().unwrap().gap_causes;
        causes
            .iter()
            .map(|cause| match cause {
                DaiGapCause::AfterComparedTime { sensor, .. }
                | DaiGapCause::SkippedByCatchup { sensor, .. }
                | DaiGapCause::ObservationsLeftOut { sensor, .. } => sensor.as_str(),
            })
            .collect()
    }

    /// Whether the collection status names `sensor` anywhere.
    fn status_names(&self, sensor: &str) -> bool {
        format!("{:?}", self.status).contains(&format!("{sensor:?}"))
    }
}

/// Makes A stop at 12:01 with everything the reads take from a sensor: cursors
/// and a last record time that hold its site back, a pair that never finished a
/// send, a catch-up gap over 12:20 and a receipt. B collects up to now, with a
/// receipt before A's.
fn stop_a(f: &Fixture) {
    collecting(f, A, m(1));
    set_cursor(f, A, Kind::Kerberos, m(1), false);
    set_gap(f, A, Kind::DhcpLease, m(19), m(21));
    collecting(f, B, NOW);
    for (sensor, time) in [(A, m(3)), (B, m(2))] {
        set_receipt(f, sensor, Kind::DhcpLease, CUSTOMER, time);
    }
}

/// Asserts what changes, and what does not, at `site`, a site A and B belong
/// to, while A is a storage sensor.
fn check_a_change_to_storage_and_back(f: &Fixture, site: &str) {
    query(f, site);
    stop_a(f);
    set_activity(f, site, "10.0.0.1", m(20), NOW);
    let receipt = |answers: &Answers| {
        let status = &answers.status;
        let site = status.sites.iter().find(|s| s.site == site).unwrap();
        site.receipts[0].sensor.clone()
    };

    let received = f.store.dai_sensor_kind_receipts(CUSTOMER).unwrap();
    assert_eq!(received.len(), 2);

    let before = Answers::read(f, site);
    assert_eq!(before.resolved.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(before.gap_sensors(), [A, A]);
    assert_none(&before.targets);
    assert_eq!(receipt(&before).as_deref(), Some(A));
    assert_eq!(before.status.catchup_gaps.len(), 1);
    assert!(before.status.sensors.iter().any(|s| s.sensor == A));
    assert!(
        before
            .status
            .sites
            .iter()
            .any(|s| { s.site == site && s.unsent_pairs == [(A.to_string(), Kind::Kerberos)] })
    );

    set_agents(f, "a", &[STORAGE]);
    let storage = Answers::read(f, site);
    // It is still a sensor the nodes give the customer.
    assert_eq!(
        f.store.dai_sensor_kind_receipts(CUSTOMER).unwrap(),
        received
    );
    assert_eq!(storage.resolved.kind, DaiSubjectKind::Ip);
    assert_none(&storage.gap_sensors());
    assert_eq!(storage.targets, [ip("10.0.0.1")]);
    assert!(!storage.status_names(A));
    assert_eq!(receipt(&storage).as_deref(), Some(B));
    // B is as it was.
    let of_b = |answers: &Answers| {
        let sensors = &answers.status.sensors;
        sensors.iter().find(|s| s.sensor == B).cloned().unwrap()
    };
    assert_eq!(of_b(&storage), of_b(&before));
    // So is everything about the sites and the subject.
    assert_eq!(storage.sites_in_use, before.sites_in_use);
    let place = |answer: DaiResolveAnswer| (answer.multi_site, answer.site, answer.subject);
    assert_eq!(
        place(storage.resolved.clone()),
        place(before.resolved.clone())
    );
    assert_eq!(
        storage.named.clone().map(place),
        before.named.clone().map(place)
    );

    set_agents(f, "a", &[INTEGRATED]);
    assert_eq!(Answers::read(f, site), before);
}

#[test]
fn a_storage_sensor_no_site_lists_is_left_out() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    check_a_change_to_storage_and_back(&f, &default);
}

#[test]
fn a_storage_sensor_a_site_lists_is_left_out() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let sensors = [A.to_string(), B.to_string()];
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &sensors, &[], &m(2))
        .unwrap();
    check_a_change_to_storage_and_back(&f, &east);
}

#[test]
fn a_storage_sensor_with_a_listed_channel_is_left_out() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[channel(A)], &m(2))
        .unwrap();
    check_a_change_to_storage_and_back(&f, &east);

    // It is in two sites whatever its role is, and its channel in one.
    for role in [INTEGRATED, STORAGE] {
        set_agents(&f, "a", &[role]);
        let item = at(None, "10.0.0.1", m(20));
        assert_eq!(
            outcome(&f, with_sensors(item.clone(), &[A])),
            Err(DaiResolveItemError::SiteAmbiguous)
        );
        let of_channel = outcome(&f, with_channels(item, &[channel(A)]));
        assert_eq!(of_channel.unwrap().site, east);
    }
}

#[test]
fn a_quiet_storage_sensor_is_not_listed_as_quiet() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    stop_a(&f);
    set_last_record(&f, A, NOW - 3 * DAY);
    let quiet = || {
        let status = f.store.dai_collection_status(CUSTOMER, NOW).unwrap();
        status.sites[0].quiet_sensors.clone()
    };
    assert_eq!(quiet(), [A]);
    set_agents(&f, "a", &[STORAGE]);
    assert_none(&quiet());
    set_agents(&f, "a", &[INTEGRATED]);
    assert_eq!(quiet(), [A]);
}

/// The site of a multi-site customer that has only a storage sensor has no
/// compared time, and stays in use.
#[test]
fn a_site_with_only_storage_sensors_makes_no_gap_and_stays_in_use() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &[A.to_string()], &[], &m(2))
        .unwrap();
    query(&f, &east);
    stop_a(&f);
    set_activity(&f, &east, "10.0.0.1", m(20), NOW);
    let before = Answers::read(&f, &east);
    assert_eq!(before.resolved.kind, DaiSubjectKind::EvidenceGap);
    assert!(before.resolved.multi_site);

    set_agents(&f, "a", &[STORAGE]);
    let storage = Answers::read(&f, &east);
    assert_eq!(storage.resolved.kind, DaiSubjectKind::Ip);
    assert_none(&storage.gap_sensors());
    assert_eq!(storage.targets, [ip("10.0.0.1")]);
    assert!(!storage.status_names(A));
    let site = storage.status.sites.iter().find(|s| s.site == east);
    assert!(site.unwrap().receipts.iter().all(|r| r.sensor.is_none()));
    assert!(storage.resolved.multi_site);
    assert_eq!(storage.sites_in_use, before.sites_in_use);
    assert_eq!(storage.resolved.subject, format!("ip:{east}/10.0.0.1"));
    assert_eq!(storage.named.unwrap().site, east);
    // The other site is judged by its own sensor.
    let other = answer(&f, at(Some(&default), "10.0.0.1", m(20)));
    assert_eq!(other.kind, DaiSubjectKind::Ip);
    assert_eq!(other.subject, format!("ip:{default}/10.0.0.1"));
}

/// The one site of a customer whose only sensors are storage sensors is still
/// its site in use.
#[test]
fn a_customer_with_only_storage_sensors_keeps_its_site_in_use() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    stop_a(&f);
    for name in ["a", "b"] {
        set_agents(&f, name, &[STORAGE]);
    }
    let answers = Answers::read(&f, &default);
    assert_eq!(answers.resolved.kind, DaiSubjectKind::Ip);
    assert_eq!(answers.named.unwrap().site, default);
    assert_none(&answers.status.sensors);
    assert_none(&answers.status.catchup_gaps);
    assert!(!answers.sites_in_use.multi_site);
    assert_eq!(answers.sites_in_use.single_site, Some(default));
}

/// A storage sensor that no site lists is the only one of the default site, which
/// stays in use, so the subjects of the customer keep their site.
#[test]
fn a_site_with_only_an_unlisted_storage_sensor_stays_in_use() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    let sensors = [B.to_string()];
    let east = f
        .dai()
        .create_site(CUSTOMER, "east", &sensors, &[], &m(2))
        .unwrap();
    // Leaves the default site to A.
    remove_node(&f, "s1");
    query(&f, &east);
    stop_a(&f);
    let subjects =
        || [&default, &east].map(|site| answer(&f, at(Some(site), "10.0.0.1", m(20))).subject);
    let expected = [&default, &east].map(|site| format!("ip:{site}/10.0.0.1"));
    for role in [INTEGRATED, STORAGE] {
        set_agents(&f, "a", &[role]);
        let answers = Answers::read(&f, &default);
        assert!(answers.sites_in_use.multi_site, "{role}");
        assert!(answers.resolved.multi_site, "{role}");
        assert_eq!(answers.status_names(A), role == INTEGRATED);
        assert_eq!(subjects(), expected, "{role}");
    }
    // Without it there is one site in use.
    remove_node(&f, "a");
    assert!(!Answers::read(&f, &default).sites_in_use.multi_site);
}

fn remove_node(f: &Fixture, name: &str) {
    let nodes = f.store.node_map();
    let node = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == name)
        .unwrap();
    nodes.remove(node.id).unwrap();
}

#[test]
fn a_name_is_a_storage_sensor_only_if_every_agent_giving_it_is() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    stop_a(&f);
    let is_left_out = || {
        let answers = Answers::read(&f, &default);
        let is_named = answers.status_names(A);
        assert_eq!(answers.gap_sensors().contains(&A), is_named);
        !is_named
    };

    // The agents of one node.
    for (configs, expected) in [
        ([STORAGE, STORAGE], true),
        ([STORAGE, INTEGRATED], false),
        ([INTEGRATED, STORAGE], false),
        ([STORAGE, r#"role = "collector""#], false),
        ([STORAGE, ""], false),
    ] {
        set_agents(&f, "a", &configs);
        assert_eq!(is_left_out(), expected, "{configs:?}");
    }

    // The agents of two nodes.
    set_agents(&f, "a", &[STORAGE]);
    assert!(is_left_out());
    add_integrated_node_with_the_name_of_a(&f, CUSTOMER);
    assert!(!is_left_out());
}

/// What another customer's node gives under the same name decides nothing.
#[test]
fn an_integrated_sensor_of_another_customer_makes_no_difference() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    // A name that two customers give is a sensor of one only if its site lists it.
    f.dai()
        .create_site(CUSTOMER, "east", &[A.to_string()], &[], &m(2))
        .unwrap();
    stop_a(&f);
    assert!(Answers::read(&f, &default).status_names(A));
    set_agents(&f, "a", &[STORAGE]);
    assert!(!Answers::read(&f, &default).status_names(A));
    add_integrated_node_with_the_name_of_a(&f, OTHER);
    assert!(!Answers::read(&f, &default).status_names(A));
}

/// Adds the node "c" of `customer`, whose sensor agent has no configuration, so
/// it is integrated, with the hostname of A's node. The node table refuses a
/// hostname in use, so the node is written as a stored row would hold it.
fn add_integrated_node_with_the_name_of_a(f: &Fixture, customer: u32) {
    add_sensor_c(f);
    let nodes = f.db().cf_handle(super::super::super::super::NODES).unwrap();
    for entry in f.db().iterator_cf(nodes, rocksdb::IteratorMode::Start) {
        let (key, value) = entry.unwrap();
        if key.is_empty() {
            continue;
        }
        let mut inner: crate::tables::InnerNode =
            super::super::super::super::deserialize(&value).unwrap();
        if inner.name == "c" {
            let profile = inner.profile.as_mut().unwrap();
            profile.hostname = "a.example".to_string();
            profile.customer_id = customer;
            let value = super::super::super::super::serialize(&inner).unwrap();
            f.db().put_cf(nodes, key, value).unwrap();
        }
    }
}

/// A sensor that a site still lists after its node went to another customer
/// leaves the first one its gaps, whatever its role is there.
#[test]
fn the_role_a_lost_sensor_has_for_another_customer_changes_nothing() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.dai()
        .create_site(CUSTOMER, "east", &[A.to_string()], &[], &m(2))
        .unwrap();
    stop_a(&f);
    move_a_away(&f);
    let integrated = Answers::read(&f, &default);
    assert_ne!(integrated.status.catchup_gaps.len(), 0);
    set_agents(&f, "a", &[STORAGE]);
    assert_eq!(Answers::read(&f, &default), integrated);
}

#[test]
fn a_draft_makes_no_storage_sensor() {
    let f = setup();
    let default = f.store.ensure_default_site(CUSTOMER).unwrap();
    stop_a(&f);
    let mut nodes = f.store.node_map();
    let old = nodes
        .iter(rocksdb::Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == "a")
        .unwrap();
    let mut new = old.clone();
    new.agents[0].draft = Some(STORAGE.to_string().try_into().unwrap());
    assert_eq!(sensor_role(&new.agents[0]), SensorRole::Integrated);
    let id = old.id;
    nodes
        .update(id, &NodeUpdate::from(old), &NodeUpdate::from(new))
        .unwrap();
    assert!(Answers::read(&f, &default).status_names(A));
}
