//! The `traffic_filter` map.

use std::collections::HashMap;

use anyhow::{Context, Result};
use ipnet::IpNet;
use jiff::Timestamp;
use rocksdb::{Direction, OptimisticTransactionDB};
use serde::{Deserialize, Serialize};

use super::Value;
use crate::{EXCLUSIVE, EntryError, Iterable, Map, Table, UniqueKey, types::FromKeyValue};

#[derive(Clone, Deserialize, Serialize)]
pub struct TrafficFilter {
    pub host_fqdn: String,
    pub rules: HashMap<IpNet, ProtocolPorts>,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating")]
    pub last_modification_time: Timestamp,
    #[serde(with = "crate::timestamp::ts_nanoseconds_saturating_option")]
    pub update_time: Option<Timestamp>,
    pub description: Option<String>,
}

impl FromKeyValue for TrafficFilter {
    fn from_key_value(_key: &[u8], value: &[u8]) -> Result<Self> {
        super::deserialize(value)
    }
}

impl UniqueKey for TrafficFilter {
    type AsBytes<'a> = &'a [u8];

    fn unique_key(&self) -> &[u8] {
        self.host_fqdn.as_bytes()
    }
}

impl Value for TrafficFilter {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Vec<u8> {
        super::serialize(self).expect("serializable")
    }
}

type RuleList = Vec<(IpNet, Option<Vec<u16>>, Option<Vec<u16>>)>;

impl TrafficFilter {
    #[must_use]
    pub fn new(
        host_fqdn: &str,
        net: IpNet,
        tcp_ports: Option<Vec<u16>>,
        udp_ports: Option<Vec<u16>>,
        description: Option<String>,
    ) -> Self {
        let mut rules = HashMap::new();
        rules.insert(
            net,
            ProtocolPorts {
                tcp_ports,
                udp_ports,
            },
        );
        Self {
            host_fqdn: host_fqdn.to_string(),
            rules,
            last_modification_time: Timestamp::now(),
            update_time: None,
            description,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    #[must_use]
    pub fn rules(&self) -> RuleList {
        self.rules
            .iter()
            .map(|(net, ports)| (*net, ports.tcp_ports().clone(), ports.udp_ports().clone()))
            .collect()
    }

    fn check_duplicate(&self, network: IpNet) -> Option<IpNet> {
        if network.addr().is_unspecified() && self.rules.contains_key(&network) {
            return Some(network);
        }
        self.rules
            .keys()
            .find(|net| {
                if net.addr().is_unspecified() {
                    false
                } else {
                    **net == network || net.contains(&network) || network.contains(*net)
                }
            })
            .copied()
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct ProtocolPorts {
    tcp_ports: Option<Vec<u16>>,
    udp_ports: Option<Vec<u16>>,
}

impl ProtocolPorts {
    fn update(&mut self, tcp_ports: Option<Vec<u16>>, udp_ports: Option<Vec<u16>>) {
        self.tcp_ports = tcp_ports;
        if let Some(tcp_ports) = &mut self.tcp_ports {
            tcp_ports.sort_unstable();
            tcp_ports.dedup();
        }

        self.udp_ports = udp_ports;
        if let Some(udp_ports) = &mut self.udp_ports {
            udp_ports.sort_unstable();
            udp_ports.dedup();
        }
    }

    #[must_use]
    pub fn tcp_ports(&self) -> &Option<Vec<u16>> {
        &self.tcp_ports
    }

    #[must_use]
    pub fn udp_ports(&self) -> &Option<Vec<u16>> {
        &self.udp_ports
    }
}

/// Functions for the `traffic_filter` map.
impl<'d> Table<'d, TrafficFilter> {
    /// Opens the  `traffic_filter` map in the database.
    ///
    /// Returns `None` if the map does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::TRAFFIC_FILTER_RULES).map(Table::new)
    }

    /// Returns `traffic_filter` for the given `host_fqdn`.
    ///
    /// # Errors
    ///
    /// * Return an error if it fails to get rules from database
    /// * Return an error if it fails to decode rules
    pub fn get(&self, host_fqdn: &str) -> Result<Option<TrafficFilter>> {
        self.map
            .get(host_fqdn.as_bytes())?
            .map(|value| TrafficFilter::from_key_value(host_fqdn.as_bytes(), value.as_ref()))
            .transpose()
    }

    /// Returns `traffic_filter`s available in the database from `Some(host_fqdns)`
    /// or all the traffic filters in the database when None is supplied.
    ///
    /// # Errors
    ///
    /// * Return an error if it fails to open database
    /// * Return an error if it fails to decode rules
    pub fn get_list<S: AsRef<str>>(
        &self,
        host_fqdns: &Option<Vec<S>>,
    ) -> Result<Option<Vec<TrafficFilter>>> {
        let Some(host_fqdns) = host_fqdns else {
            return self
                .iter(Direction::Forward, None)
                .collect::<Result<Vec<_>>>()
                .map(|list| if list.is_empty() { None } else { Some(list) });
        };

        host_fqdns
            .iter()
            .filter_map(|host_fqdn| self.get(host_fqdn.as_ref()).transpose())
            .collect::<Result<Vec<_>>>()
            .map(|list| if list.is_empty() { None } else { Some(list) })
    }

    /// Adds new rules
    ///
    /// # Errors
    ///
    /// * Returns [`EntryError::Taken`] inside the error, and adds nothing, if
    ///   `network` equals or overlaps that of a rule of `host_fqdn`
    /// * Returns an error if it fails to open database
    /// * Returns an error if it fails to encode rules
    /// * Returns an error if it fails to insert rule in database
    pub fn add_rules(
        &self,
        host_fqdn: &str,
        network: IpNet,
        tcp_ports: Option<Vec<u16>>,
        udp_ports: Option<Vec<u16>>,
        description: Option<String>,
    ) -> Result<usize> {
        let Some(mut entry) = self.get(host_fqdn)? else {
            let entry = TrafficFilter::new(host_fqdn, network, tcp_ports, udp_ports, description);
            return self.put(&entry).map(|()| entry.len());
        };
        if let Some(net) = entry.check_duplicate(network) {
            return Err(anyhow::Error::new(EntryError::Taken)
                .context(format!("Duplicate rule found. \"{net}\"")));
        }
        entry.rules.insert(
            network,
            ProtocolPorts {
                tcp_ports,
                udp_ports,
            },
        );
        entry.last_modification_time = Timestamp::now();
        self.put(&entry).map(|()| entry.len())
    }

    /// Updates ports or description of network
    ///
    /// # Errors
    ///
    /// * Returns an error if it fails to open database
    /// * Returns [`EntryError::NotFound`] inside the error if `host_fqdn` does
    ///   not exist in database, or its rules do not have `network`
    /// * Returns an error if it fails to write updated rules in database
    pub fn update(
        &self,
        host_fqdn: &str,
        network: IpNet,
        tcp_ports: Option<Vec<u16>>,
        udp_ports: Option<Vec<u16>>,
        description: Option<String>,
    ) -> Result<usize> {
        let key = host_fqdn.as_bytes();
        crate::util::retry_on_contention(move || {
            let txn = self.map.db.transaction();
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .context("cannot read traffic filter")?
            else {
                return Err(EntryError::NotFound.reading("Host not found"));
            };
            let mut entry = TrafficFilter::from_key_value(key, &value)?;
            let Some(ports) = entry.rules.get_mut(&network) else {
                return Err(EntryError::NotFound.reading("Rule not found"));
            };
            ports.update(tcp_ports.clone(), udp_ports.clone());
            if let Some(description) = &description {
                entry.description = Some(description.clone());
            }
            entry.last_modification_time = Timestamp::now();
            self.put_with_transaction(&entry, &txn)?;
            #[cfg(test)]
            super::run_hook(super::HookPoint::EntryCommit, self.map.db);
            txn.commit().context("failed to update traffic filter")?;
            Ok(entry.len())
        })
    }

    /// Removes the given networks from the host's rules. Networks that are not
    /// present are ignored. The entry is removed entirely if its rules become
    /// empty. Returns the number of remaining rules, or `0` if the rule is
    /// absent.
    ///
    /// # Errors
    ///
    /// * Returns an error if it fails to open database
    /// * Returns an error if it fails to write updated rules in database
    pub fn remove_rules(&self, host_fqdn: &str, networks: &[IpNet]) -> Result<usize> {
        let Some(mut entry) = self.get(host_fqdn)? else {
            return Ok(0);
        };
        for network in networks {
            _ = entry.rules.remove(network); // ignore when the network doesn't exist
        }
        entry.last_modification_time = Timestamp::now();
        if entry.rules.is_empty() {
            self.remove(host_fqdn).map(|()| 0)
        } else {
            self.put(&entry).map(|()| entry.len())
        }
    }

    /// Updates `update_time` for the given `host_fqdn`. Does nothing and
    /// returns `Ok(())` if the rule is absent.
    ///
    /// # Errors
    ///
    /// * Returns an error if it fails to open database
    /// * Returns an error if it fails to write updated rules in database
    pub fn update_time(&self, host_fqdn: &str) -> Result<()> {
        let Some(mut entry) = self.get(host_fqdn)? else {
            return Ok(());
        };
        entry.update_time = Some(Timestamp::now());

        self.put(&entry)
    }

    /// Removes a `traffic_filter` with the given `host_fqdn`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails.
    pub fn remove(&self, host_fqdn: &str) -> Result<()> {
        self.map.delete(host_fqdn.as_bytes())
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashMap;
    use std::sync::Arc;

    use anyhow::Result;
    use ipnet::IpNet;
    use rocksdb::Direction;

    use super::{ProtocolPorts, TrafficFilter};
    use crate::tables::{HookPoint, Value, set_hook};
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::types::FromKeyValue;
    use crate::{EntryError, Iterable, Store, Table};

    const FIXTURE_TIMESTAMP: &str = "2000-02-29T12:34:56.123456789Z";
    const FIXTURE_BYTES: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/traffic_filter_literal_bytes_v0_62.bin"
    ));

    /// Builds the deterministic `TrafficFilter` encoded by the literal-byte fixture.
    ///
    /// Uses exactly one rule entry so `HashMap` iteration order does not affect
    /// serialized bytes.
    fn fixture_traffic_filter() -> TrafficFilter {
        let timestamp = FIXTURE_TIMESTAMP
            .parse::<jiff::Timestamp>()
            .expect("valid RFC3339 timestamp");
        let mut rules = HashMap::new();
        rules.insert(
            "192.168.1.0/24".parse::<IpNet>().expect("valid IpNet"),
            ProtocolPorts {
                tcp_ports: Some(vec![80, 443]),
                udp_ports: Some(vec![53]),
            },
        );
        TrafficFilter {
            host_fqdn: "fixture.example.com".to_string(),
            rules,
            last_modification_time: timestamp,
            update_time: Some(timestamp),
            description: Some("literal-byte fixture".to_string()),
        }
    }

    #[test]
    fn stored_value_bytes_match_literal_fixture() -> Result<()> {
        let record = TrafficFilter::from_key_value(b"fixture.example.com", FIXTURE_BYTES)?;
        let expected = fixture_traffic_filter();

        assert_eq!(record.host_fqdn, expected.host_fqdn);
        assert_eq!(
            record.last_modification_time,
            expected.last_modification_time
        );
        assert_eq!(record.update_time, expected.update_time);
        assert_eq!(record.description, expected.description);
        assert_eq!(record.rules.len(), expected.rules.len());
        for (net, ports) in &expected.rules {
            let decoded_ports = record
                .rules
                .get(net)
                .expect("fixture rule network present after decode");
            assert_eq!(decoded_ports.tcp_ports(), ports.tcp_ports());
            assert_eq!(decoded_ports.udp_ports(), ports.udp_ports());
        }

        let written_bytes = expected.value();
        assert_eq!(written_bytes, FIXTURE_BYTES);

        Ok(())
    }

    #[test]
    fn insert_get_remove() {
        let (_permit, store) = setup_store();
        let table = store.traffic_filter_map();

        assert_eq!(table.iter(Direction::Forward, None).count(), 0);

        let host_fqdn = "node1.example.com";
        let network = "172.30.1.0/24";
        let tcp_ports = Some(vec![80, 8000]);

        let entry = create_entry(host_fqdn, network, tcp_ports);

        assert!(table.insert(&entry).is_ok());
        assert_eq!(table.iter(Direction::Forward, None).count(), 1);

        let res = table.get(host_fqdn);
        assert!(res.is_ok());
        if let Ok(tf) = res {
            assert!(tf.is_some());
            if let Some(tf) = tf {
                assert!(tf.update_time.is_none());
                assert_eq!(&tf.host_fqdn, host_fqdn);
                assert!(tf.rules.contains_key(&network.parse().unwrap()));
            }
        }

        let res = table.get_list(&Option::<Vec<String>>::None);
        assert!(res.is_ok());
        assert_eq!(res.unwrap().map(|r| r.len()), Some(1));

        assert_eq!(table.remove_rules("something else", &[]).ok(), Some(0));
        assert_eq!(
            table
                .remove_rules(host_fqdn, &[network.parse().unwrap()])
                .ok(),
            Some(0)
        );
        assert_eq!(table.iter(Direction::Forward, None).count(), 0);
    }

    #[test]
    fn check_duplicate_update() {
        let (_permit, store) = setup_store();
        let table = store.traffic_filter_map();

        assert!(table.get("unknown_host").unwrap().is_none());

        let host_fqdn = "node1.example.com";
        let any = "0.0.0.0/0";
        let tcp = Some(vec![80, 8000]);
        let entry = create_entry(host_fqdn, any, tcp.clone());
        assert!(table.insert(&entry).is_ok());

        let error = table
            .add_rules(host_fqdn, any.parse().unwrap(), Some(vec![80]), None, None)
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&crate::EntryError::Taken));
        assert_eq!(error.to_string(), "Duplicate rule found. \"0.0.0.0/0\"");
        assert_eq!(
            table.get(host_fqdn).unwrap().unwrap().rules(),
            entry.rules()
        );

        let network = "172.30.0.0/16".parse().unwrap();
        assert!(table.add_rules(host_fqdn, network, tcp, None, None).is_ok());

        let new_tcp_ports = vec![8080, 8888];
        let subnet_network = "172.30.1.0/24".parse().unwrap();
        // The rules come in no fixed order.
        let rules = || {
            let mut rules = table.get(host_fqdn).unwrap().unwrap().rules();
            rules.sort_unstable_by_key(|(network, ..)| *network);
            rules
        };
        let before = rules();
        let error = table
            .add_rules(
                host_fqdn,
                subnet_network,
                Some(new_tcp_ports.clone()),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&crate::EntryError::Taken));
        assert_eq!(error.to_string(), "Duplicate rule found. \"172.30.0.0/16\"");
        assert_eq!(rules(), before);

        assert!(
            table
                .update(host_fqdn, network, Some(new_tcp_ports), None, None)
                .is_ok()
        );

        let r = table.get(host_fqdn);
        assert!(r.is_ok());
        if let Ok(Some(tf)) = r
            && let Some(rule) = tf.rules.get(&network)
        {
            assert_eq!(rule.tcp_ports, Some(vec![8080, 8888]));
        }
    }

    fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
        (permit, store)
    }

    fn create_entry(name: &str, network: &str, tcp_ports: Option<Vec<u16>>) -> TrafficFilter {
        TrafficFilter::new(name, network.parse().unwrap(), tcp_ports, None, None)
    }

    #[test]
    fn update_refuses_a_missing_host_or_rule() {
        let (_permit, store) = setup_store();
        let table = store.traffic_filter_map();
        let network: IpNet = "172.30.0.0/16".parse().unwrap();
        let other: IpNet = "10.0.0.0/8".parse().unwrap();
        let assert_refused = |host: &str, network, text: &str| {
            let error = table
                .update(host, network, Some(vec![1]), None, None)
                .unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&EntryError::NotFound));
            assert_eq!(error.to_string(), text);
            assert!(!format!("{error:?}").contains(host));
            assert!(!format!("{error:?}").contains(&network.to_string()));
        };

        table
            .insert(&create_entry("host1", "172.30.0.0/16", Some(vec![80])))
            .unwrap();
        assert_refused("host2", network, "Host not found");
        assert_refused("host1", other, "Rule not found");
        let error = table
            .insert(&create_entry("host1", "10.0.0.0/8", None))
            .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&EntryError::Taken));

        // A host or rule removed while the update runs is not stored again.
        set_hook(HookPoint::EntryCommit, move |db| {
            let table = Table::<TrafficFilter>::open(db).unwrap();
            table.add_rules("host1", other, None, None, None).unwrap();
            table.remove_rules("host1", &[network]).unwrap();
        });
        assert_refused("host1", network, "Rule not found");
        set_hook(HookPoint::EntryCommit, |db| {
            let table = Table::<TrafficFilter>::open(db).unwrap();
            table.remove("host1").unwrap();
        });
        assert_refused("host1", other, "Host not found");
        assert!(table.get("host1").unwrap().is_none());

        // A stored row that does not decode is damage.
        table.map.put(b"host1", &[0xff]).unwrap();
        let error = table
            .update("host1", network, None, None, None)
            .unwrap_err();
        assert!(!error.is::<EntryError>());
    }

    #[test]
    fn of_two_concurrent_updates_both_are_stored() {
        let (_permit, store) = setup_store();
        let table = store.traffic_filter_map();
        let network: IpNet = "172.30.0.0/16".parse().unwrap();
        table
            .insert(&create_entry("host1", "172.30.0.0/16", Some(vec![80])))
            .unwrap();
        set_hook(HookPoint::EntryCommit, move |db| {
            Table::<TrafficFilter>::open(db)
                .unwrap()
                .update("host1", network, None, None, Some("note".to_string()))
                .unwrap();
        });
        table
            .update("host1", network, Some(vec![443]), None, None)
            .unwrap();
        let stored = table.get("host1").unwrap().unwrap();
        assert_eq!(stored.description.as_deref(), Some("note"));
        assert_eq!(stored.rules[&network].tcp_ports, Some(vec![443]));
    }
}
