//! The customers that the tables of the store name, read from one snapshot.

use std::collections::BTreeSet;

use anyhow::{Context, Result, anyhow};
use rocksdb::{IteratorMode, OptimisticTransactionDB, SnapshotWithThreadMode};
use serde::de::DeserializeOwned;

use super::{
    CustomerDataDeletionJob, InnerNode, Model, NetworkListSet, OwnedNetworkSet, SentaEndpoint,
    SentaEndpointCustomer, TimeSeriesGenerationPolicy, TrainingDefinition,
};
use crate::{Store, types::FromKeyValue};

/// The customer numbers that the rows of each table name, as of one moment.
///
/// [`Store::customer_references`] returns it. Each field holds the numbers of
/// one table, each once, and says nothing about the other tables: whether a
/// number in a table counts as a use of the customer is for the caller to
/// decide.
///
/// Only the tables named by the fields are searched. Not searched are, among
/// others:
///
/// - the detection events;
/// - the tables of device identification (DAI);
/// - the capture channels, and which of them are watched;
/// - the alerts, of which [`AlertTable::list`](crate::AlertTable::list) finds those of
///   a customer;
/// - the packet holds;
/// - the metrics of hosts and Data Stores, which
///   [`MetricsTable::holds_customer`](crate::MetricsTable::holds_customer)
///   searches;
/// - the times at which customer networks changed;
/// - the detection scenario lists and the statuses engines report about them;
/// - the history of sensor names.
///
/// So a customer that is in no field can still be named there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomerReferences {
    /// The customers of the applied profiles (`profile`) of the nodes.
    pub applied_profiles: BTreeSet<u32>,
    /// The customers of the draft profiles (`profile_draft`) of the nodes.
    pub draft_profiles: BTreeSet<u32>,
    /// The customers with a trust state in
    /// [`Store::senta_endpoint_customer_map`].
    pub endpoint_customers: BTreeSet<u32>,
    /// The customers of the enrolled endpoints in
    /// [`Store::senta_endpoint_map`].
    pub endpoints: BTreeSet<u32>,
    /// The customers with a data deletion job, whatever its state.
    pub data_deletion_jobs: BTreeSet<u32>,
    /// The customers with a row in [`Store::customer_networks_map`], also one
    /// that lists no network.
    pub customer_networks: BTreeSet<u32>,
    /// The customers with a row in [`Store::network_lists_map`], also one
    /// whose lists are empty.
    pub network_lists: BTreeSet<u32>,
    /// The customers of the models.
    pub models: BTreeSet<u32>,
    /// The customers of the training definitions.
    pub training_definitions: BTreeSet<u32>,
    /// The customers of the time series generation policies.
    pub time_series_generation_policies: BTreeSet<u32>,
}

impl Store {
    /// Returns the customers that the nodes, the endpoint tables, the data
    /// deletion jobs, the customer networks, the network lists, the models,
    /// the training definitions and the time series generation policies name.
    ///
    /// All tables are read from one database snapshot, each once: a write that
    /// commits while this runs is in all of the answer or in none of it. Of a
    /// node only its own record is read, so an agent or external service that
    /// is missing or cannot be read changes nothing. Nothing is written.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a row of one of the
    /// tables cannot be read. It names the table and, where the row's key gives
    /// it, the customer's number, and nothing else of the row.
    pub fn customer_references(&self) -> Result<CustomerReferences> {
        let db = self.states.db();
        let reader = Reader {
            db,
            snapshot: db.snapshot(),
        };

        let mut applied_profiles = BTreeSet::new();
        let mut draft_profiles = BTreeSet::new();
        for node in reader.indexed_rows::<InnerNode>(super::NODES)? {
            let node = node?;
            applied_profiles.extend(node.profile.map(|profile| profile.customer_id));
            draft_profiles.extend(node.profile_draft.map(|profile| profile.customer_id));
        }
        #[cfg(test)]
        tests::run_after_first_table(self);

        Ok(CustomerReferences {
            applied_profiles,
            draft_profiles,
            endpoint_customers: reader.customer_keys(
                super::SENTA_ENDPOINT_CUSTOMERS,
                SentaEndpointCustomer::from_key_value,
            )?,
            endpoints: reader
                .rows(super::SENTA_ENDPOINTS, SentaEndpoint::from_key_value)?
                .map(|row| row.map(|endpoint| endpoint.customer_id))
                .collect::<Result<_>>()?,
            data_deletion_jobs: reader.customer_keys(
                super::CUSTOMER_DELETION_JOBS,
                CustomerDataDeletionJob::from_key_value,
            )?,
            customer_networks: reader
                .customer_keys(super::CUSTOMER_NETWORKS, value_only::<OwnedNetworkSet>)?,
            network_lists: reader
                .customer_keys(super::NETWORK_LISTS, value_only::<NetworkListSet>)?,
            models: reader
                .indexed_rows::<Model>(super::MODELS)?
                .map(|row| row.map(|model| model.customer_id))
                .collect::<Result<_>>()?,
            training_definitions: reader
                .rows(
                    super::TRAINING_DEFINITIONS,
                    value_only::<TrainingDefinition>,
                )?
                .map(|row| row.map(|definition| definition.customer_id))
                .collect::<Result<_>>()?,
            time_series_generation_policies: reader
                .indexed_rows::<TimeSeriesGenerationPolicy>(super::TIME_SERIES_GENERATION_POLICY)?
                .map(|row| row.map(|policy| policy.customer_id))
                .collect::<Result<_>>()?,
        })
    }
}

/// Decodes a row of which only the value is needed.
fn value_only<T: DeserializeOwned>(_key: &[u8], value: &[u8]) -> Result<T> {
    super::deserialize(value)
}

/// A key and its value, as an iterator of the database returns them.
type RawRow = (Box<[u8]>, Box<[u8]>);

/// Reads whole tables from one snapshot.
///
/// The error of a row that cannot be decoded is made here, without the cause:
/// a decoding error can quote the row, and that of an endpoint names its ID.
struct Reader<'d> {
    db: &'d OptimisticTransactionDB,
    snapshot: SnapshotWithThreadMode<'d, OptimisticTransactionDB>,
}

impl Reader<'_> {
    /// Returns every entry of `table`.
    fn entries(&self, table: &'static str) -> Result<impl Iterator<Item = Result<RawRow>> + '_> {
        let cf = self
            .db
            .cf_handle(table)
            .with_context(|| format!("no table {table:?}"))?;
        Ok(self
            .snapshot
            .iterator_cf(cf, IteratorMode::Start)
            .map(move |entry| entry.with_context(|| format!("cannot read table {table:?}"))))
    }

    /// Returns every row of `table`, decoded with `decode`.
    fn rows<T>(
        &self,
        table: &'static str,
        decode: impl Fn(&[u8], &[u8]) -> Result<T>,
    ) -> Result<impl Iterator<Item = Result<T>>> {
        Ok(self.entries(table)?.map(move |entry| {
            let (key, value) = entry?;
            decode(&key, &value).map_err(|_| unreadable_row(table))
        }))
    }

    /// Returns every row of `table`, an indexed map, without the index it
    /// keeps under the empty key.
    fn indexed_rows<T: FromKeyValue>(
        &self,
        table: &'static str,
    ) -> Result<impl Iterator<Item = Result<T>>> {
        Ok(self
            .entries(table)?
            .filter(|entry| !matches!(entry, Ok((key, _)) if key.is_empty()))
            .map(move |entry| {
                let (key, value) = entry?;
                T::from_key_value(&key, &value).map_err(|_| unreadable_row(table))
            }))
    }

    /// Returns the customers of `table`, whose keys are customer numbers in
    /// big-endian byte order. Each row is decoded with `decode` too, so that
    /// one that cannot be read is an error.
    fn customer_keys<T>(
        &self,
        table: &'static str,
        decode: impl Fn(&[u8], &[u8]) -> Result<T>,
    ) -> Result<BTreeSet<u32>> {
        self.entries(table)?
            .map(|entry| {
                let (key, value) = entry?;
                let customer_id = <[u8; 4]>::try_from(key.as_ref())
                    .map(u32::from_be_bytes)
                    .map_err(|_| unreadable_row(table))?;
                decode(&key, &value).map_err(|_| {
                    anyhow!("cannot decode the row of customer {customer_id} in table {table:?}")
                })?;
                Ok(customer_id)
            })
            .collect()
    }
}

/// Returns the error of a row of `table` that cannot be decoded.
fn unreadable_row(table: &str) -> anyhow::Error {
    anyhow!("cannot decode a row in table {table:?}")
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use jiff::Timestamp;
    use uuid::Uuid;

    use super::*;
    use crate::{
        Agent, AgentKind, AgentStatus, ClusteringModelTypeRef, CounterpartScope,
        CustomerDataDeletionService, CustomerDataDeletionServiceResult, CustomerDataDeletionStatus,
        ExternalService, ExternalServiceKind, GroupByUnit, HostNetworkGroup, Lifecycle, Measure,
        ModelMethod, Node, NodeProfile, OwnedNetwork, PolicyState, RawEventKind,
        SentaEndpointKeysetVersion, SlotSize, TrainingRead, UniqueKey, WindowSize,
        collections::Indexed as _,
        event::NetworkType,
        tables::{
            AGENTS, CUSTOMER_DELETION_JOBS, CUSTOMER_NETWORKS, EXTERNAL_SERVICES, MODELS,
            NETWORK_LISTS, NODES, SENTA_ENDPOINT_CUSTOMERS, SENTA_ENDPOINTS,
            TIME_SERIES_GENERATION_POLICY, TRAINING_DEFINITIONS, TrainingDefinitions, Value as _,
        },
        test::{DbGuard, acquire_db_permit},
    };

    type Hook = Box<dyn FnOnce(&Store)>;

    thread_local! {
        static AFTER_FIRST_TABLE: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs the hook this thread set, if any, once.
    pub(super) fn run_after_first_table(store: &Store) {
        if let Some(hook) = AFTER_FIRST_TABLE.take() {
            hook(store);
        }
    }

    /// The tables read, each with whether its keys are customer numbers.
    const TABLES: [(&str, bool); 9] = [
        (NODES, false),
        (SENTA_ENDPOINT_CUSTOMERS, true),
        (SENTA_ENDPOINTS, false),
        (CUSTOMER_DELETION_JOBS, true),
        (CUSTOMER_NETWORKS, true),
        (NETWORK_LISTS, true),
        (MODELS, false),
        (TRAINING_DEFINITIONS, false),
        (TIME_SERIES_GENERATION_POLICY, false),
    ];

    struct Fixture {
        store: Store,
        _dirs: [tempfile::TempDir; 2],
        _permit: DbGuard<'static>,
    }

    fn setup() -> Fixture {
        let permit = acquire_db_permit();
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        Fixture {
            store: Store::new(dirs[0].path(), dirs[1].path(), None).unwrap(),
            _dirs: dirs,
            _permit: permit,
        }
    }

    fn put_raw(store: &Store, table: &str, key: &[u8], value: &[u8]) {
        let db = store.states.db();
        db.put_cf(db.cf_handle(table).unwrap(), key, value).unwrap();
    }

    fn set<const N: usize>(customers: [u32; N]) -> BTreeSet<u32> {
        BTreeSet::from(customers)
    }

    fn profile(customer_id: u32, hostname: &str) -> NodeProfile {
        NodeProfile {
            customer_id,
            description: String::new(),
            hostname: hostname.to_string(),
        }
    }

    fn put_node(store: &Store, name: &str, applied: Option<u32>, draft: Option<u32>) -> u32 {
        put_node_with(store, name, applied, draft, Vec::new(), Vec::new())
    }

    fn put_node_with(
        store: &Store,
        name: &str,
        applied: Option<u32>,
        draft: Option<u32>,
        agents: Vec<Agent>,
        external_services: Vec<ExternalService>,
    ) -> u32 {
        store
            .node_map()
            .put(&Node {
                id: 0,
                name: name.to_string(),
                name_draft: None,
                profile: applied.map(|customer_id| profile(customer_id, name)),
                profile_draft: draft.map(|customer_id| profile(customer_id, name)),
                agents,
                external_services,
                creation_time: Timestamp::UNIX_EPOCH,
                host_address: None,
            })
            .unwrap()
    }

    fn put_endpoint_customer(store: &Store, customer_id: u32) {
        let db = store.states.db();
        let txn = db.transaction();
        store
            .senta_endpoint_customer_map()
            .write_row(
                &txn,
                &SentaEndpointCustomer {
                    customer_id,
                    trust_state: vec![1],
                    customer_endpoint_id: Uuid::from_u128(1),
                    customer_key_name: "key".to_string(),
                    install_id: "install".to_string(),
                    last_keyset: SentaEndpointKeysetVersion::default(),
                    recovery_key_version: 1,
                },
            )
            .unwrap();
        txn.commit().unwrap();
    }

    fn put_endpoint(store: &Store, endpoint_id: u128, customer_id: u32) {
        let db = store.states.db();
        let txn = db.transaction();
        store
            .senta_endpoint_map()
            .write_row(
                &txn,
                &SentaEndpoint {
                    endpoint_id: Uuid::from_u128(endpoint_id),
                    customer_id,
                    customer_endpoint_id: Uuid::from_u128(1),
                    spki_hash: [0; 32],
                    standing: "active".to_string(),
                    host_name: "host".to_string(),
                    os: "os".to_string(),
                    senta_version: "1".to_string(),
                    bundle: "bundle".to_string(),
                    enrolled_at: 1,
                    last_connected_at: 1,
                    connected: false,
                },
            )
            .unwrap();
        txn.commit().unwrap();
    }

    fn put_job(store: &Store, customer_id: u32, status: CustomerDataDeletionStatus) {
        let job = CustomerDataDeletionJob::new(
            customer_id,
            vec![CustomerDataDeletionServiceResult {
                service: CustomerDataDeletionService::Review,
                host_fqdns: Vec::new(),
                status,
                requested_at: 1,
                completed_at: None,
                error: None,
            }],
        );
        put_raw(
            store,
            CUSTOMER_DELETION_JOBS,
            &job.unique_key(),
            &job.value(),
        );
    }

    fn put_networks(store: &Store, customer_id: u32) {
        let networks = vec![OwnedNetwork {
            name: "office".to_string(),
            network_type: NetworkType::Intranet,
            group: HostNetworkGroup::new(
                Vec::new(),
                vec!["10.0.0.0/8".parse().unwrap()],
                Vec::new(),
            ),
        }];
        store
            .customer_networks_map()
            .replace(customer_id, 1, networks)
            .unwrap();
    }

    fn put_network_lists(store: &Store, customer_id: u32) {
        store
            .network_lists_map()
            .replace(customer_id, 1, Vec::new(), Vec::new())
            .unwrap();
    }

    fn model_type() -> ClusteringModelTypeRef {
        ClusteringModelTypeRef::Catalog {
            id: "http_url".to_string(),
            version: 1,
        }
    }

    fn put_model(store: &Store, name: &str, customer_id: u32) {
        store
            .model_map()
            .add_model(Model {
                id: 0,
                name: name.to_string(),
                version: 1,
                kind: "Prefix".to_string(),
                max_event_id_num: 1,
                classification_id: None,
                raw_event_kind: "http".to_string(),
                log_kind: None,
                customer_id,
                instance: None,
                trained_at: Timestamp::UNIX_EPOCH,
                classifier_generation: 1,
                trained_run_id: 1,
                trained_definition: String::new(),
                previous: None,
                clusters_applied: None,
                trained_sources: Vec::new(),
                clustering_model_type: model_type(),
                training_read: TrainingRead {
                    first: 1,
                    last: 1,
                    days: Vec::new(),
                },
                detection_model_states: Vec::new(),
                cluster_count_at_training: None,
            })
            .unwrap();
    }

    fn put_definition(store: &Store, name: &str, customer_id: u32) {
        let db = store.states.db();
        let txn = db.transaction();
        TrainingDefinitions::open(db)
            .unwrap()
            .put(
                &txn,
                &TrainingDefinition {
                    name: name.to_string(),
                    customer_id,
                    instance: None,
                    method: ModelMethod::Prefix,
                    raw_event_kind: "http".to_string(),
                    log_kind: None,
                    sources: Vec::new(),
                    indicator: None,
                    clustering_model_type: model_type(),
                    definition: String::new(),
                    cloning: false,
                    last_run: None,
                    created_at: Timestamp::UNIX_EPOCH,
                    updated_at: Timestamp::UNIX_EPOCH,
                },
            )
            .unwrap();
        txn.commit().unwrap();
    }

    fn put_policy(store: &Store, name: &str, customer_id: u32) {
        store
            .time_series_generation_policy_map()
            .indexed_map
            .insert(TimeSeriesGenerationPolicy {
                id: 0,
                name: name.to_string(),
                raw_event_kind: RawEventKind::Conn,
                measure: Measure::Count,
                group_by: None,
                group_by_unit: GroupByUnit::Ip,
                counterpart_scope: CounterpartScope::Any,
                slot_size: SlotSize::FifteenMinutes,
                window_size: WindowSize::OneDay,
                utc_offset: 0,
                src_ip: None,
                dst_ip: None,
                sensors: Vec::new(),
                time_series_type: None,
                customer_id,
                state: PolicyState::Draft,
                assignee: None,
                data_store: None,
                creation_time: Timestamp::UNIX_EPOCH,
                site: "site".to_string(),
                site_history: Vec::new(),
            })
            .unwrap();
    }

    /// Names a customer of its own in each field, `first` and the numbers
    /// after it in the order of the fields.
    fn fill(store: &Store, first: u32) -> CustomerReferences {
        put_node(store, "node", Some(first), Some(first + 1));
        put_endpoint_customer(store, first + 2);
        put_endpoint(store, 1, first + 3);
        put_job(store, first + 4, CustomerDataDeletionStatus::InProgress);
        put_networks(store, first + 5);
        put_network_lists(store, first + 6);
        put_model(store, "model", first + 7);
        put_definition(store, "definition", first + 8);
        put_policy(store, "policy", first + 9);
        CustomerReferences {
            applied_profiles: set([first]),
            draft_profiles: set([first + 1]),
            endpoint_customers: set([first + 2]),
            endpoints: set([first + 3]),
            data_deletion_jobs: set([first + 4]),
            customer_networks: set([first + 5]),
            network_lists: set([first + 6]),
            models: set([first + 7]),
            training_definitions: set([first + 8]),
            time_series_generation_policies: set([first + 9]),
        }
    }

    #[test]
    fn an_empty_store_names_no_customer() {
        let f = setup();
        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences::default()
        );
    }

    /// The last customer is 4294967295, and each table alone fills its field
    /// alone.
    #[test]
    fn a_customer_is_in_the_field_of_its_table_only() {
        type Case = (fn(&Store), CustomerReferences);

        const MAX: u32 = u32::MAX;
        let none = CustomerReferences::default;
        let cases: [Case; 10] = [
            (
                |store| {
                    put_node(store, "n", Some(MAX), None);
                },
                CustomerReferences {
                    applied_profiles: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| {
                    put_node(store, "n", None, Some(MAX));
                },
                CustomerReferences {
                    draft_profiles: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_endpoint_customer(store, MAX),
                CustomerReferences {
                    endpoint_customers: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_endpoint(store, 1, MAX),
                CustomerReferences {
                    endpoints: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_job(store, MAX, CustomerDataDeletionStatus::InProgress),
                CustomerReferences {
                    data_deletion_jobs: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_networks(store, MAX),
                CustomerReferences {
                    customer_networks: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_network_lists(store, MAX),
                CustomerReferences {
                    network_lists: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_model(store, "m", MAX),
                CustomerReferences {
                    models: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_definition(store, "d", MAX),
                CustomerReferences {
                    training_definitions: set([MAX]),
                    ..none()
                },
            ),
            (
                |store| put_policy(store, "p", MAX),
                CustomerReferences {
                    time_series_generation_policies: set([MAX]),
                    ..none()
                },
            ),
        ];
        for (put, expected) in cases {
            let f = setup();
            put(&f.store);
            assert_eq!(f.store.customer_references().unwrap(), expected);
        }

        let f = setup();
        let expected = fill(&f.store, MAX - 9);
        assert_eq!(f.store.customer_references().unwrap(), expected);
    }

    #[test]
    fn a_customer_is_once_in_every_field_whose_table_names_it() {
        let f = setup();
        let store = &f.store;
        put_node(store, "a", Some(7), Some(7));
        put_node(store, "b", Some(7), Some(7));
        put_endpoint_customer(store, 7);
        put_endpoint(store, 1, 7);
        put_endpoint(store, 2, 7);
        put_job(store, 7, CustomerDataDeletionStatus::InProgress);
        put_networks(store, 7);
        put_network_lists(store, 7);
        for name in ["a", "b"] {
            put_model(store, name, 7);
            put_definition(store, name, 7);
            put_policy(store, name, 7);
        }
        assert_eq!(
            store.customer_references().unwrap(),
            CustomerReferences {
                applied_profiles: set([7]),
                draft_profiles: set([7]),
                endpoint_customers: set([7]),
                endpoints: set([7]),
                data_deletion_jobs: set([7]),
                customer_networks: set([7]),
                network_lists: set([7]),
                models: set([7]),
                training_definitions: set([7]),
                time_series_generation_policies: set([7]),
            }
        );
    }

    #[test]
    fn a_node_names_the_customers_of_its_two_profiles() {
        let f = setup();
        put_node(&f.store, "none", None, None);
        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences::default()
        );

        put_node(&f.store, "both", Some(1), Some(2));
        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences {
                applied_profiles: set([1]),
                draft_profiles: set([2]),
                ..CustomerReferences::default()
            }
        );
    }

    #[test]
    fn deletion_jobs_count_in_every_state() {
        let f = setup();
        put_job(&f.store, 1, CustomerDataDeletionStatus::InProgress);
        put_job(&f.store, 2, CustomerDataDeletionStatus::Failed);
        put_job(&f.store, 3, CustomerDataDeletionStatus::Succeeded);
        assert_eq!(
            f.store.customer_references().unwrap().data_deletion_jobs,
            set([1, 2, 3])
        );
    }

    /// The write in between removes the node of customer 1 and adds networks
    /// of customer 2. Tables read without a common snapshot would give both
    /// customers, a state the store never had.
    #[test]
    fn a_write_during_the_read_is_not_in_the_answer() {
        let f = setup();
        let node = put_node(&f.store, "node", Some(1), None);
        AFTER_FIRST_TABLE.set(Some(Box::new(move |store| {
            store.node_map().remove(node).unwrap();
            put_networks(store, 2);
        })));

        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences {
                applied_profiles: set([1]),
                ..CustomerReferences::default()
            }
        );
        assert!(
            AFTER_FIRST_TABLE.take().is_none(),
            "the write did not run during the read"
        );
        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences {
                customer_networks: set([2]),
                ..CustomerReferences::default()
            }
        );
    }

    /// The unreadable row is the last of its table, and its error names the
    /// table, and the customer only where the key is its number.
    #[test]
    fn an_unreadable_row_fails_the_read_naming_its_table() {
        let f = setup();
        let expected = fill(&f.store, 1);
        let db = f.store.states.db();
        for (table, by_customer) in TABLES {
            let cf = db.cf_handle(table).unwrap();
            let (key, message) = if by_customer {
                (
                    u32::MAX.to_be_bytes().to_vec(),
                    format!("cannot decode the row of customer 4294967295 in table {table:?}"),
                )
            } else {
                (
                    // An endpoint ID, or a name after the others.
                    vec![b'z'; 16],
                    format!("cannot decode a row in table {table:?}"),
                )
            };
            put_raw(&f.store, table, &key, b"\xffsecret");
            let (last, _) = db
                .iterator_cf(cf, IteratorMode::End)
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(last.as_ref(), key);

            let error = f.store.customer_references().unwrap_err();
            // The alternate form has the whole chain of causes.
            assert_eq!(format!("{error:#}"), message);
            assert_eq!(error.chain().count(), 1);

            db.delete_cf(cf, &key).unwrap();
            assert_eq!(f.store.customer_references().unwrap(), expected);
        }
    }

    /// A key that is no customer number, or no endpoint ID, is not shown.
    #[test]
    fn a_malformed_key_fails_the_read_naming_its_table() {
        let f = setup();
        fill(&f.store, 1);
        let db = f.store.states.db();
        for table in TABLES
            .into_iter()
            .filter_map(|(table, by_customer)| by_customer.then_some(table))
            .chain([SENTA_ENDPOINTS])
        {
            let cf = db.cf_handle(table).unwrap();
            let (_, value) = db
                .iterator_cf(cf, IteratorMode::Start)
                .next()
                .unwrap()
                .unwrap();
            put_raw(&f.store, table, b"zzzzz", &value);
            let error = f.store.customer_references().unwrap_err();
            assert_eq!(
                format!("{error:#}"),
                format!("cannot decode a row in table {table:?}")
            );
            db.delete_cf(cf, b"zzzzz").unwrap();
        }
    }

    #[test]
    fn the_agents_and_external_services_of_a_node_are_not_read() {
        let f = setup();
        let agent = |key: &str| Agent {
            node_id: 0,
            key: key.to_string(),
            kind: AgentKind::Sensor,
            status: AgentStatus::Enabled,
            config: None,
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: Vec::new(),
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        };
        let service = |key: &str| ExternalService {
            node_id: 0,
            key: key.to_string(),
            kind: ExternalServiceKind::DataStore,
            status: AgentStatus::Enabled,
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: Vec::new(),
            instance: None,
            applied_config_digest: None,
            applied_listen_port: None,
        };
        let id = put_node_with(
            &f.store,
            "node",
            Some(1),
            Some(2),
            vec![agent("missing"), agent("unreadable")],
            vec![service("missing"), service("unreadable")],
        );
        let db = f.store.states.db();
        for table in [AGENTS, EXTERNAL_SERVICES] {
            let cf = db.cf_handle(table).unwrap();
            let key = |name: &str| [&id.to_be_bytes()[..], name.as_bytes()].concat();
            assert!(db.get_cf(cf, key("missing")).unwrap().is_some());
            assert!(db.get_cf(cf, key("unreadable")).unwrap().is_some());
            db.delete_cf(cf, key("missing")).unwrap();
            put_raw(&f.store, table, &key("unreadable"), &[0; 3]);
        }
        assert!(f.store.node_map().get_by_id(id).is_err());

        assert_eq!(
            f.store.customer_references().unwrap(),
            CustomerReferences {
                applied_profiles: set([1]),
                draft_profiles: set([2]),
                ..CustomerReferences::default()
            }
        );
    }
}
