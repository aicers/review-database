//! The customer data deletion jobs table.

use anyhow::{Context, Result, bail};
use rocksdb::OptimisticTransactionDB;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::sensor_customer::CustomerSensorPeriods;
use crate::{EXCLUSIVE, Map, Table, UniqueKey, tables::Value as ValueTrait, types::FromKeyValue};

/// The stored value of a customer deletion job: its service results, its
/// periodic time series IDs, its abandoned hosts, its endpoint IDs and its
/// sensor periods.
pub(crate) type StoredCustomerDataDeletionJob = (
    Vec<CustomerDataDeletionServiceResult>,
    Vec<String>,
    Vec<String>,
    Vec<Uuid>,
    Vec<CustomerSensorPeriods>,
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerDataDeletionJob {
    pub customer_id: u32,
    pub service_results: Vec<CustomerDataDeletionServiceResult>,
    /// The decimal IDs of the customer's time series generation policies whose periodic time
    /// series the Data Store deletes. They are kept here because the policies themselves are
    /// removed in the Review stage.
    pub periodic_time_series_ids: Vec<String>,
    /// The hosts a System Administrator gave up on, sorted and without duplicates. Each one is a
    /// host FQDN of the job's `Review` result.
    pub abandoned_hosts: Vec<String>,
    /// The IDs of the customer's Clumit Endpoint (`senta`) endpoints, sorted and without
    /// duplicates, whose rows the deletion removes.
    ///
    /// The list is fixed when the job is first created by
    /// [`Store::create_customer_data_deletion_job`](crate::Store::create_customer_data_deletion_job),
    /// which reads it from the endpoint table in the same transaction; [`Table::update`] and
    /// [`Table::give_up`] refuse to change it, and [`Table::add_service`] and
    /// [`Table::update_service`] keep it as stored.
    pub endpoint_ids: Vec<Uuid>,
    /// The sensors the customer has or had, sorted by name and without duplicates, each with the
    /// periods in which it belonged to the customer. A sensor can belong to several customers one
    /// after the other, so what a deletion removes of a sensor goes by these times.
    ///
    /// Like `endpoint_ids`, the list is fixed when the job is first created by
    /// [`Store::create_customer_data_deletion_job`](crate::Store::create_customer_data_deletion_job),
    /// which reads it from the history of the sensor names
    /// ([`SensorCustomerTable`](crate::SensorCustomerTable)); [`Table::update`] and
    /// [`Table::give_up`] refuse to change it, and [`Table::add_service`] and
    /// [`Table::update_service`] keep it as stored. So it still tells the periods after the
    /// customer was removed from that history, and every retry reads the same ones.
    ///
    /// While the job is unfinished, a write of a node that would make the list wrong is refused
    /// with [`CustomerDeletionInProgress`](crate::CustomerDeletionInProgress). Once the job is
    /// finished, such writes are accepted, so a period without an end may have ended since. A
    /// finished job with such a period therefore cannot become unfinished again: see
    /// [`CustomerDeletionFinished`].
    pub sensor_periods: Vec<CustomerSensorPeriods>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerDataDeletionServiceResult {
    pub service: CustomerDataDeletionService,
    pub host_fqdns: Vec<String>,
    pub status: CustomerDataDeletionStatus,
    /// Records when the most recent deletion attempt was requested, in nanoseconds since the Unix
    /// epoch (UTC). A retry replaces the previous value.
    pub requested_at: i64,
    /// Stores the completion time in nanoseconds since the Unix epoch (UTC), or `None` if the
    /// deletion has not completed.
    pub completed_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CustomerDataDeletionService {
    Review,
    Sensor,
    SemiSupervised,
    /// The deletion of the customer's data in the Data Store. Its result names the Data Store's
    /// server name, `<instance:03>.giganto.<hostname>`, as its only host FQDN.
    DataStore,
    /// The uninstall of the modules installed on one of the customer's hosts. Its result names
    /// that host as its only host FQDN.
    ModuleRemoval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustomerDataDeletionStatus {
    InProgress,
    Succeeded,
    Failed,
}

/// The refusal of a change that would make a finished deletion job unfinished again.
///
/// A job is finished once every service result is `Succeeded`, also if it has none. From then on
/// its sensors can be given to other customers, so a period without an end in
/// [`CustomerDataDeletionJob::sensor_periods`] may cover the time of the next customer. Were the
/// job unfinished again, that period would count again. A finished job without such a period can
/// become unfinished.
///
/// [`Table::update`], [`Table::give_up`], [`Table::add_service`] and [`Table::update_service`]
/// return it inside their error, where [`anyhow::Error::downcast_ref`] finds it. Nothing was
/// written.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the data deletion of customer {customer_id} is finished and cannot be taken up again")]
pub struct CustomerDeletionFinished {
    /// The customer whose deletion job is finished.
    pub customer_id: u32,
}

impl CustomerDataDeletionJob {
    /// Creates a job with the given service results, no periodic time series IDs, no abandoned
    /// hosts, no endpoint IDs and no sensor periods.
    #[must_use]
    pub fn new(customer_id: u32, service_results: Vec<CustomerDataDeletionServiceResult>) -> Self {
        Self {
            customer_id,
            service_results,
            periodic_time_series_ids: Vec::new(),
            abandoned_hosts: Vec::new(),
            endpoint_ids: Vec::new(),
            sensor_periods: Vec::new(),
        }
    }

    /// Returns whether any service result of the job is not `Succeeded`.
    ///
    /// A job with no service result has none that is not `Succeeded`.
    pub(crate) fn is_unfinished(&self) -> bool {
        any_unfinished(&self.service_results)
    }

    /// Validates every service result and the abandoned hosts.
    pub(crate) fn validate(&self) -> Result<()> {
        for (index, result) in self.service_results.iter().enumerate() {
            result.validate().with_context(|| {
                format!("invalid customer deletion service result at index {index}")
            })?;
        }
        self.validate_abandoned_hosts()
    }

    /// Checks that the abandoned hosts are sorted, without duplicates, and each a host FQDN of
    /// the `Review` result.
    fn validate_abandoned_hosts(&self) -> Result<()> {
        if self
            .abandoned_hosts
            .windows(2)
            .any(|pair| pair.first() >= pair.last())
        {
            bail!("abandoned hosts must be sorted and without duplicates");
        }
        let review_hosts = self
            .service_results
            .iter()
            .find(|result| result.service == CustomerDataDeletionService::Review)
            .map_or(&[][..], |result| result.host_fqdns.as_slice());
        if let Some(host) = self
            .abandoned_hosts
            .iter()
            .find(|host| !review_hosts.contains(host))
        {
            bail!("abandoned host {host} is not a host of the Review service result");
        }
        Ok(())
    }

    fn stored_value(&self) -> Result<Vec<u8>> {
        super::serialize(&(
            &self.service_results,
            &self.periodic_time_series_ids,
            &self.abandoned_hosts,
            &self.endpoint_ids,
            &self.sensor_periods,
        ))
    }
}

impl CustomerDataDeletionServiceResult {
    fn validate(&self) -> Result<()> {
        if self.host_fqdns.iter().any(String::is_empty) {
            bail!("host FQDNs must not contain an empty value");
        }

        match self.service {
            CustomerDataDeletionService::Review => {}
            CustomerDataDeletionService::Sensor
            | CustomerDataDeletionService::SemiSupervised
            | CustomerDataDeletionService::DataStore
            | CustomerDataDeletionService::ModuleRemoval => {
                if self.host_fqdns.len() != 1 {
                    bail!(
                        "{:?} service result requires exactly one host FQDN",
                        self.service
                    );
                }
            }
        }
        Ok(())
    }

    fn matches(&self, existing: &Self) -> bool {
        match self.service {
            CustomerDataDeletionService::Review => {
                existing.service == CustomerDataDeletionService::Review
            }
            CustomerDataDeletionService::Sensor
            | CustomerDataDeletionService::SemiSupervised
            | CustomerDataDeletionService::DataStore
            | CustomerDataDeletionService::ModuleRemoval => {
                existing.service == self.service && existing.host_fqdns == self.host_fqdns
            }
        }
    }
}

impl UniqueKey for CustomerDataDeletionJob {
    type AsBytes<'a> = [u8; size_of::<u32>()];

    fn unique_key(&self) -> Self::AsBytes<'_> {
        self.customer_id.to_be_bytes()
    }
}

impl ValueTrait for CustomerDataDeletionJob {
    type AsBytes<'a> = Vec<u8>;

    fn value(&self) -> Self::AsBytes<'_> {
        self.stored_value()
            .expect("derived job fields serialize infallibly into an in-memory Vec")
    }
}

impl FromKeyValue for CustomerDataDeletionJob {
    fn from_key_value(key: &[u8], value: &[u8]) -> Result<Self> {
        let customer_id = u32::from_be_bytes(
            key.try_into()
                .context("customer deletion job key must be four bytes")?,
        );
        let (
            service_results,
            periodic_time_series_ids,
            abandoned_hosts,
            endpoint_ids,
            sensor_periods,
        ): StoredCustomerDataDeletionJob = super::deserialize(value)?;
        Ok(Self {
            customer_id,
            service_results,
            periodic_time_series_ids,
            abandoned_hosts,
            endpoint_ids,
            sensor_periods,
        })
    }
}

/// Functions for the customer data deletion jobs table.
impl<'d> Table<'d, CustomerDataDeletionJob> {
    /// Opens the customer data deletion jobs table in the database.
    ///
    /// Returns `None` if the table does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Map::open(db, super::CUSTOMER_DELETION_JOBS).map(Table::new)
    }

    /// Returns the deletion job for the given customer.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database operation fails.
    pub fn get(&self, customer_id: u32) -> Result<Option<CustomerDataDeletionJob>> {
        let key = customer_id.to_be_bytes();
        let Some(value) = self.map.get(&key)? else {
            return Ok(None);
        };
        Ok(Some(CustomerDataDeletionJob::from_key_value(
            &key,
            value.as_ref(),
        )?))
    }

    /// Returns the deletion job for the given customer, read for update within `txn`.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database operation fails.
    pub(crate) fn get_for_update(
        &self,
        txn: &rocksdb::Transaction<'_, OptimisticTransactionDB>,
        customer_id: u32,
    ) -> Result<Option<CustomerDataDeletionJob>> {
        let key = customer_id.to_be_bytes();
        txn.get_for_update_cf(self.map.cf, key, EXCLUSIVE)
            .context("cannot read customer deletion job")?
            .map(|value| CustomerDataDeletionJob::from_key_value(&key, &value))
            .transpose()
    }

    /// Returns whether the given customer has an unfinished deletion job, and makes `txn` and the
    /// creation of a job of the customer conflict, whichever of them commits first.
    ///
    /// The job is read for update, so a job created after this read makes `txn` conflict. That
    /// alone would let `txn` commit unnoticed between the reads of the creation and its commit. So
    /// if there is no job, its missing row is deleted: that stores nothing, but it counts as a
    /// write of the row, which the creation reads for update before anything else.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is invalid or the database operation fails.
    pub(super) fn is_unfinished_against_creation(
        &self,
        txn: &rocksdb::Transaction<'_, OptimisticTransactionDB>,
        customer_id: u32,
    ) -> Result<bool> {
        if let Some(job) = self.get_for_update(txn, customer_id)? {
            return Ok(job.is_unfinished());
        }
        txn.delete_cf(self.map.cf, customer_id.to_be_bytes())
            .context("cannot reserve customer deletion job")?;
        Ok(false)
    }

    /// Replaces a deletion job if its stored value has not changed.
    ///
    /// The service results, the periodic time series IDs, the abandoned hosts, the endpoint
    /// IDs and the sensor periods are compared and written together. The endpoint IDs and the
    /// sensor periods are fixed when the job is first created, so `new` must carry those of `old`.
    ///
    /// # Errors
    ///
    /// Returns an error if the customer IDs differ, the endpoint IDs or the sensor periods of `new`
    /// differ from those of `old`, a new service result is invalid, or the new abandoned hosts are
    /// not sorted, have duplicates or name a host outside the `Review` result.
    /// Returns a [`CustomerDeletionFinished`] inside the error if `old` is finished, `new` is not,
    /// and a sensor period has no end.
    ///
    /// After these checks, returns [`EntryError::NotFound`](crate::EntryError::NotFound) inside the
    /// error if the job does not exist, and [`EntryError::Changed`](crate::EntryError::Changed) if
    /// the stored value does not match `old`. Returns an error if a database operation fails.
    pub fn update(
        &self,
        old: &CustomerDataDeletionJob,
        new: &CustomerDataDeletionJob,
    ) -> Result<()> {
        check_same_customer(old, new)?;
        check_same_fixed_lists(old, new)?;
        check_stays_finished(
            old.customer_id,
            &old.sensor_periods,
            old.is_unfinished(),
            new.is_unfinished(),
        )?;
        new.validate()?;

        let key = old.unique_key();
        self.replace_row((&key, &old.value()), (&key, &new.value()))
    }

    /// Gives up on hosts of a deletion job, replacing the job if its stored value has not changed.
    ///
    /// `new` is written whole: its service results, which carry the retry's status reset, its
    /// periodic time series IDs, which may have been read again, and its abandoned hosts, which
    /// must keep every host of `old` and may add more. Its endpoint IDs and its sensor periods must
    /// be those of `old`.
    ///
    /// # Errors
    ///
    /// Returns an error if the customer IDs differ, the endpoint IDs or the sensor periods of `new`
    /// differ from those of `old`, a new service result is invalid, the new abandoned hosts are not
    /// sorted, have duplicates, name a host outside the `Review` result or leave out one of
    /// `old`'s, or the service results of `new` differ from those of `old` in length or in the
    /// service or host FQDNs at any position.
    /// Returns a [`CustomerDeletionFinished`] inside the error if `old` is finished, `new` is not,
    /// and a sensor period has no end.
    ///
    /// After these checks, returns [`EntryError::NotFound`](crate::EntryError::NotFound) inside the
    /// error if the job does not exist, and [`EntryError::Changed`](crate::EntryError::Changed) if
    /// the stored value does not match `old`. Returns an error if a database operation fails.
    pub fn give_up(
        &self,
        old: &CustomerDataDeletionJob,
        new: &CustomerDataDeletionJob,
    ) -> Result<()> {
        check_same_customer(old, new)?;
        check_same_fixed_lists(old, new)?;
        check_stays_finished(
            old.customer_id,
            &old.sensor_periods,
            old.is_unfinished(),
            new.is_unfinished(),
        )?;
        new.validate()?;
        let same_results = old.service_results.len() == new.service_results.len()
            && old
                .service_results
                .iter()
                .zip(&new.service_results)
                .all(|(old, new)| old.service == new.service && old.host_fqdns == new.host_fqdns);
        if !same_results {
            bail!("service results must keep the services and host FQDNs of the stored job");
        }
        if let Some(host) = old
            .abandoned_hosts
            .iter()
            .find(|host| new.abandoned_hosts.binary_search(host).is_err())
        {
            bail!("abandoned host {host} must remain abandoned");
        }

        let key = old.unique_key();
        self.replace_row((&key, &old.value()), (&key, &new.value()))
    }

    /// Adds a service result to an existing customer deletion job.
    ///
    /// The job's periodic time series IDs, abandoned hosts, endpoint IDs and sensor periods are
    /// left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if the result is invalid, the customer does not exist, the service result
    /// already exists, the stored value is invalid, or the database operation fails. Returns a
    /// [`CustomerDeletionFinished`] inside the error if the job is finished, the result is not
    /// `Succeeded`, and a sensor period has no end.
    pub fn add_service(
        &self,
        customer_id: u32,
        result: &CustomerDataDeletionServiceResult,
    ) -> Result<()> {
        result.validate()?;
        let key = customer_id.to_be_bytes();

        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .context("cannot read customer deletion job")?
            else {
                bail!("customer deletion job does not exist");
            };
            let (
                mut service_results,
                periodic_time_series_ids,
                abandoned_hosts,
                endpoint_ids,
                sensor_periods,
            ): StoredCustomerDataDeletionJob = super::deserialize(value.as_ref())?;
            if service_results
                .iter()
                .any(|existing| result.matches(existing))
            {
                bail!("customer deletion service result already exists");
            }
            let was_unfinished = any_unfinished(&service_results);
            service_results.push(result.clone());
            check_stays_finished(
                customer_id,
                &sensor_periods,
                was_unfinished,
                any_unfinished(&service_results),
            )?;

            let value = super::serialize(&(
                &service_results,
                &periodic_time_series_ids,
                &abandoned_hosts,
                &endpoint_ids,
                &sensor_periods,
            ))?;
            txn.put_cf(self.map.cf, key, value)
                .context("failed to write customer deletion job")?;
            txn.commit()
                .context("failed to add customer deletion service result")?;
            Ok(())
        })
    }

    /// Updates a service result in an existing customer deletion job.
    ///
    /// The job's periodic time series IDs, abandoned hosts, endpoint IDs and sensor periods are
    /// left unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if the result is invalid, the customer or service result does not exist,
    /// the stored value is invalid, or the database operation fails. Returns a
    /// [`CustomerDeletionFinished`] inside the error if the job is finished, the result is not
    /// `Succeeded`, and a sensor period has no end.
    pub fn update_service(
        &self,
        customer_id: u32,
        result: &CustomerDataDeletionServiceResult,
    ) -> Result<()> {
        result.validate()?;
        let key = customer_id.to_be_bytes();

        crate::util::retry_on_contention(|| {
            let txn = self.map.db.transaction();
            let Some(value) = txn
                .get_for_update_cf(self.map.cf, key, EXCLUSIVE)
                .context("cannot read customer deletion job")?
            else {
                bail!("customer deletion job does not exist");
            };
            let (
                mut service_results,
                periodic_time_series_ids,
                abandoned_hosts,
                endpoint_ids,
                sensor_periods,
            ): StoredCustomerDataDeletionJob = super::deserialize(value.as_ref())?;
            let was_unfinished = any_unfinished(&service_results);
            let Some(existing) = service_results
                .iter_mut()
                .find(|existing| result.matches(existing))
            else {
                bail!("customer deletion service result does not exist");
            };
            existing.status = result.status;
            existing.requested_at = result.requested_at;
            existing.completed_at = result.completed_at;
            existing.error.clone_from(&result.error);
            check_stays_finished(
                customer_id,
                &sensor_periods,
                was_unfinished,
                any_unfinished(&service_results),
            )?;

            let value = super::serialize(&(
                &service_results,
                &periodic_time_series_ids,
                &abandoned_hosts,
                &endpoint_ids,
                &sensor_periods,
            ))?;
            txn.put_cf(self.map.cf, key, value)
                .context("failed to write customer deletion job")?;
            txn.commit()
                .context("failed to update customer deletion service result")?;
            Ok(())
        })
    }
}

/// Returns whether any of `results` is not `Succeeded`.
fn any_unfinished(results: &[CustomerDataDeletionServiceResult]) -> bool {
    results
        .iter()
        .any(|result| result.status != CustomerDataDeletionStatus::Succeeded)
}

/// Refuses to make a finished job unfinished if one of its `periods` has no end; see
/// [`CustomerDeletionFinished`].
fn check_stays_finished(
    customer_id: u32,
    periods: &[CustomerSensorPeriods],
    was_unfinished: bool,
    becomes_unfinished: bool,
) -> Result<()> {
    let open = || {
        periods
            .iter()
            .flat_map(|of_sensor| &of_sensor.periods)
            .any(|period| period.end.is_none())
    };
    if !was_unfinished && becomes_unfinished && open() {
        return Err(CustomerDeletionFinished { customer_id }.into());
    }
    Ok(())
}

/// Refuses a `new` job whose endpoint IDs or sensor periods differ from those of `old`, which are
/// fixed when the job is first created.
fn check_same_fixed_lists(
    old: &CustomerDataDeletionJob,
    new: &CustomerDataDeletionJob,
) -> Result<()> {
    if old.endpoint_ids != new.endpoint_ids {
        bail!(
            "endpoint IDs of the customer deletion job of customer {} are fixed when it is \
             created and cannot change",
            old.customer_id
        );
    }
    if old.sensor_periods != new.sensor_periods {
        bail!(
            "sensor periods of the customer deletion job of customer {} are fixed when it is \
             created and cannot change",
            old.customer_id
        );
    }
    Ok(())
}

fn check_same_customer(old: &CustomerDataDeletionJob, new: &CustomerDataDeletionJob) -> Result<()> {
    if old.customer_id != new.customer_id {
        bail!(
            "customer ID mismatch: old customer ID {} does not match new customer ID {}",
            old.customer_id,
            new.customer_id
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use rocksdb::Direction;

    use super::*;
    use crate::CustomerSensorPart;
    use crate::test::{DbGuard, acquire_db_permit};
    use crate::{Iterable, Store};

    fn setup_store() -> (
        DbGuard<'static>,
        tempfile::TempDir,
        tempfile::TempDir,
        Store,
    ) {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        (permit, db_dir, backup_dir, store)
    }

    fn service_result(
        service: CustomerDataDeletionService,
        host_fqdns: &[&str],
        status: CustomerDataDeletionStatus,
        requested_at: i64,
    ) -> CustomerDataDeletionServiceResult {
        CustomerDataDeletionServiceResult {
            service,
            host_fqdns: host_fqdns
                .iter()
                .map(|host_fqdn| (*host_fqdn).to_owned())
                .collect(),
            status,
            requested_at,
            completed_at: None,
            error: None,
        }
    }

    #[test]
    fn stores_and_iterates_jobs_with_expected_encoding() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let review = service_result(
            CustomerDataDeletionService::Review,
            &["review.example", "review-2.example"],
            CustomerDataDeletionStatus::InProgress,
            10,
        );
        let first = CustomerDataDeletionJob::new(0x0102_0304, vec![review.clone()]);
        let second = CustomerDataDeletionJob::new(7, Vec::new());

        assert_eq!(table.get(first.customer_id).unwrap(), None);
        table.insert(&first).unwrap();
        assert!(table.insert(&first).is_err());
        table.put(&second).unwrap();

        let overwritten = CustomerDataDeletionJob::new(
            first.customer_id,
            vec![
                review,
                service_result(
                    CustomerDataDeletionService::Sensor,
                    &["sensor.example"],
                    CustomerDataDeletionStatus::Succeeded,
                    20,
                ),
            ],
        );
        table.put(&overwritten).unwrap();
        assert_eq!(
            table.get(first.customer_id).unwrap(),
            Some(overwritten.clone())
        );

        let jobs = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(jobs, vec![second, overwritten.clone()]);

        let key = first.customer_id.to_be_bytes();
        assert_eq!(key, [1, 2, 3, 4]);
        let stored = table.map.db.get_cf(table.map.cf, key).unwrap().unwrap();
        assert_eq!(
            stored,
            super::super::serialize(&(
                &overwritten.service_results,
                Vec::<String>::new(),
                Vec::<String>::new(),
                Vec::<Uuid>::new(),
                Vec::<CustomerSensorPeriods>::new(),
            ))
            .unwrap()
        );
    }

    #[test]
    fn validates_host_fqdns_for_each_service() {
        // A customer with no node left may still have records in the Central Manager.
        for host_fqdns in [
            &[][..],
            &["review.example"][..],
            &["review.example", "review-2.example"][..],
        ] {
            assert!(
                service_result(
                    CustomerDataDeletionService::Review,
                    host_fqdns,
                    CustomerDataDeletionStatus::InProgress,
                    1,
                )
                .validate()
                .is_ok()
            );
        }

        for host_fqdns in [&[""][..], &["review.example", ""][..]] {
            assert!(
                service_result(
                    CustomerDataDeletionService::Review,
                    host_fqdns,
                    CustomerDataDeletionStatus::InProgress,
                    1,
                )
                .validate()
                .is_err()
            );
        }

        for service in [
            CustomerDataDeletionService::Sensor,
            CustomerDataDeletionService::SemiSupervised,
            CustomerDataDeletionService::DataStore,
            CustomerDataDeletionService::ModuleRemoval,
        ] {
            assert!(
                service_result(
                    service,
                    &["sensor.example"],
                    CustomerDataDeletionStatus::InProgress,
                    1,
                )
                .validate()
                .is_ok()
            );

            for host_fqdns in [
                &[][..],
                &[""][..],
                &["sensor.example", "sensor-2.example"][..],
                &["sensor.example", ""][..],
            ] {
                assert!(
                    service_result(
                        service,
                        host_fqdns,
                        CustomerDataDeletionStatus::InProgress,
                        1,
                    )
                    .validate()
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn identifies_service_results_by_service_and_host_fqdns() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let customer_id = 1;
        table
            .insert(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
            .unwrap();

        let review = service_result(
            CustomerDataDeletionService::Review,
            &["review.example", "review-2.example"],
            CustomerDataDeletionStatus::InProgress,
            1,
        );
        table.add_service(customer_id, &review).unwrap();
        assert!(
            table
                .add_service(
                    customer_id,
                    &service_result(
                        CustomerDataDeletionService::Review,
                        &["another-review.example"],
                        CustomerDataDeletionStatus::InProgress,
                        1,
                    ),
                )
                .is_err()
        );

        let sensor = service_result(
            CustomerDataDeletionService::Sensor,
            &["sensor.example"],
            CustomerDataDeletionStatus::InProgress,
            2,
        );
        table.add_service(customer_id, &sensor).unwrap();
        assert!(table.add_service(customer_id, &sensor).is_err());
        table
            .add_service(
                customer_id,
                &service_result(
                    CustomerDataDeletionService::Sensor,
                    &["sensor-2.example"],
                    CustomerDataDeletionStatus::InProgress,
                    3,
                ),
            )
            .unwrap();
        table
            .add_service(
                customer_id,
                &service_result(
                    CustomerDataDeletionService::SemiSupervised,
                    &["sensor.example"],
                    CustomerDataDeletionStatus::InProgress,
                    4,
                ),
            )
            .unwrap();

        assert!(
            table
                .update_service(
                    customer_id,
                    &service_result(
                        CustomerDataDeletionService::SemiSupervised,
                        &["missing.example"],
                        CustomerDataDeletionStatus::Failed,
                        5,
                    ),
                )
                .is_err()
        );
        assert!(table.add_service(999, &sensor).is_err());
        assert!(table.update_service(999, &sensor).is_err());

        let stored = table.get(customer_id).unwrap().unwrap();
        assert_eq!(stored.service_results.len(), 4);
    }

    #[test]
    fn updates_only_the_matching_service_result() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let customer_id = 2;
        let review = service_result(
            CustomerDataDeletionService::Review,
            &["review.example", "review-2.example"],
            CustomerDataDeletionStatus::Succeeded,
            1,
        );
        let sensor = service_result(
            CustomerDataDeletionService::Sensor,
            &["sensor.example"],
            CustomerDataDeletionStatus::InProgress,
            2,
        );
        let semi_supervised = service_result(
            CustomerDataDeletionService::SemiSupervised,
            &["semi.example"],
            CustomerDataDeletionStatus::InProgress,
            3,
        );
        table
            .insert(&CustomerDataDeletionJob::new(
                customer_id,
                vec![review.clone(), sensor, semi_supervised.clone()],
            ))
            .unwrap();

        let update = CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Sensor,
            host_fqdns: vec!["sensor.example".to_owned()],
            status: CustomerDataDeletionStatus::Failed,
            requested_at: 20,
            completed_at: Some(30),
            error: Some("deletion failed".to_owned()),
        };
        table.update_service(customer_id, &update).unwrap();

        let stored = table.get(customer_id).unwrap().unwrap();
        assert_eq!(stored.service_results.len(), 3);
        assert!(stored.service_results.contains(&review));
        assert!(stored.service_results.contains(&semi_supervised));
        assert!(stored.service_results.contains(&update));
    }

    #[test]
    fn conditionally_updates_matching_job() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = CustomerDataDeletionJob::new(
            6,
            vec![
                service_result(
                    CustomerDataDeletionService::Review,
                    &["review.example", "review-2.example"],
                    CustomerDataDeletionStatus::InProgress,
                    10,
                ),
                service_result(
                    CustomerDataDeletionService::Sensor,
                    &["sensor.example"],
                    CustomerDataDeletionStatus::InProgress,
                    20,
                ),
            ],
        );
        let mut new = old.clone();
        new.service_results = vec![
            CustomerDataDeletionServiceResult {
                service: CustomerDataDeletionService::Sensor,
                host_fqdns: vec!["sensor-new.example".to_owned()],
                status: CustomerDataDeletionStatus::Succeeded,
                requested_at: 30,
                completed_at: Some(40),
                error: None,
            },
            CustomerDataDeletionServiceResult {
                service: CustomerDataDeletionService::Review,
                host_fqdns: vec!["review-new.example".to_owned()],
                status: CustomerDataDeletionStatus::Failed,
                requested_at: 50,
                completed_at: Some(60),
                error: Some("deletion failed".to_owned()),
            },
        ];
        table.insert(&old).unwrap();

        table.update(&old, &new).unwrap();

        assert_eq!(table.get(old.customer_id).unwrap(), Some(new));
    }

    #[test]
    fn rejects_stale_job_after_single_service_update() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = CustomerDataDeletionJob::new(
            7,
            vec![service_result(
                CustomerDataDeletionService::Sensor,
                &["sensor.example"],
                CustomerDataDeletionStatus::InProgress,
                10,
            )],
        );
        table.insert(&old).unwrap();
        let saved_result = CustomerDataDeletionServiceResult {
            service: CustomerDataDeletionService::Sensor,
            host_fqdns: vec!["sensor.example".to_owned()],
            status: CustomerDataDeletionStatus::Succeeded,
            requested_at: 20,
            completed_at: Some(30),
            error: None,
        };
        table
            .update_service(old.customer_id, &saved_result)
            .unwrap();
        let mut new = old.clone();
        new.service_results = vec![CustomerDataDeletionServiceResult {
            status: CustomerDataDeletionStatus::Failed,
            requested_at: 40,
            completed_at: Some(50),
            error: Some("stale failure".to_owned()),
            ..old.service_results.first().unwrap().clone()
        }];

        let error = table.update(&old, &new).unwrap_err();

        assert_eq!(error.to_string(), "old value mismatch");
        assert_eq!(
            table.get(old.customer_id).unwrap().unwrap().service_results,
            vec![saved_result]
        );
    }

    #[test]
    fn compares_every_service_result_field_and_order() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let expected = vec![
            CustomerDataDeletionServiceResult {
                service: CustomerDataDeletionService::Review,
                host_fqdns: vec!["review.example".to_owned()],
                status: CustomerDataDeletionStatus::Failed,
                requested_at: 10,
                completed_at: Some(20),
                error: Some("original error".to_owned()),
            },
            service_result(
                CustomerDataDeletionService::Sensor,
                &["sensor.example"],
                CustomerDataDeletionStatus::InProgress,
                30,
            ),
        ];

        let mut requested_at = expected.clone();
        requested_at.first_mut().unwrap().requested_at = 11;
        let mut completed_at = expected.clone();
        completed_at.first_mut().unwrap().completed_at = Some(21);
        let mut error_detail = expected.clone();
        error_detail.first_mut().unwrap().error = Some("different error".to_owned());
        let mut status = expected.clone();
        status.first_mut().unwrap().status = CustomerDataDeletionStatus::Succeeded;
        let mut host_fqdns = expected.clone();
        host_fqdns.last_mut().unwrap().host_fqdns = vec!["sensor-2.example".to_owned()];
        let mut service = expected.clone();
        service.last_mut().unwrap().service = CustomerDataDeletionService::SemiSupervised;
        let mut order = expected.clone();
        order.reverse();
        // A stale update must not discard a result added after the caller's read.
        let mut extra_result = expected.clone();
        extra_result.push(service_result(
            CustomerDataDeletionService::SemiSupervised,
            &["semi-supervised.example"],
            CustomerDataDeletionStatus::InProgress,
            40,
        ));

        for (offset, (field, current_service_results)) in [
            ("requested_at", requested_at),
            ("completed_at", completed_at),
            ("error", error_detail),
            ("status", status),
            ("host_fqdns", host_fqdns),
            ("service", service),
            ("order", order),
            ("extra_result", extra_result),
        ]
        .into_iter()
        .enumerate()
        {
            let customer_id = 100 + u32::try_from(offset).unwrap();
            let old = CustomerDataDeletionJob::new(customer_id, expected.clone());
            let current = CustomerDataDeletionJob::new(customer_id, current_service_results);
            let mut new = old.clone();
            new.service_results.first_mut().unwrap().requested_at = 99;
            table.insert(&current).unwrap();

            let error = table.update(&old, &new).unwrap_err();

            assert_eq!(
                error.to_string(),
                "old value mismatch",
                "failed to detect mismatch in {field}"
            );
            assert_eq!(table.get(customer_id).unwrap(), Some(current));
        }
    }

    #[test]
    fn concurrent_conditional_updates_allow_only_one_winner() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let store = Arc::new(store);
        let old = CustomerDataDeletionJob::new(
            8,
            vec![service_result(
                CustomerDataDeletionService::Review,
                &["review.example"],
                CustomerDataDeletionStatus::InProgress,
                10,
            )],
        );
        store.customer_data_deletion_map().insert(&old).unwrap();
        let candidates = [
            CustomerDataDeletionJob::new(
                old.customer_id,
                vec![CustomerDataDeletionServiceResult {
                    status: CustomerDataDeletionStatus::Succeeded,
                    requested_at: 20,
                    completed_at: Some(30),
                    ..old.service_results.first().unwrap().clone()
                }],
            ),
            CustomerDataDeletionJob::new(
                old.customer_id,
                vec![CustomerDataDeletionServiceResult {
                    status: CustomerDataDeletionStatus::Failed,
                    requested_at: 40,
                    completed_at: Some(50),
                    error: Some("competing failure".to_owned()),
                    ..old.service_results.first().unwrap().clone()
                }],
            ),
        ];
        let barrier = Arc::new(Barrier::new(3));
        let handles = candidates
            .into_iter()
            .map(|new| {
                let store = Arc::clone(&store);
                let old = old.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let result = store.customer_data_deletion_map().update(&old, &new);
                    (new, result)
                })
            })
            .collect::<Vec<_>>();

        barrier.wait();
        let outcomes = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(
            outcomes.iter().filter(|(_, result)| result.is_ok()).count(),
            1
        );
        let winner = outcomes
            .iter()
            .find_map(|(job, result)| result.is_ok().then_some(job))
            .unwrap();
        let loser_error = outcomes
            .iter()
            .find_map(|(_, result)| result.as_ref().err())
            .unwrap();
        assert_eq!(loser_error.to_string(), "old value mismatch");
        assert_eq!(
            store
                .customer_data_deletion_map()
                .get(old.customer_id)
                .unwrap()
                .as_ref(),
            Some(winner)
        );
    }

    #[test]
    fn validates_conditional_update_inputs_without_modifying_database() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let stored = CustomerDataDeletionJob::new(
            9,
            vec![service_result(
                CustomerDataDeletionService::Review,
                &["review.example"],
                CustomerDataDeletionStatus::InProgress,
                10,
            )],
        );
        table.insert(&stored).unwrap();

        let mut wrong_customer = stored.clone();
        wrong_customer.customer_id += 1;
        assert_eq!(
            table
                .update(&stored, &wrong_customer)
                .unwrap_err()
                .to_string(),
            "customer ID mismatch: old customer ID 9 does not match new customer ID 10"
        );
        assert_eq!(table.get(wrong_customer.customer_id).unwrap(), None);
        assert_eq!(table.get(stored.customer_id).unwrap(), Some(stored.clone()));

        let missing = CustomerDataDeletionJob::new(11, Vec::new());
        assert_eq!(
            table.update(&missing, &missing).unwrap_err().to_string(),
            "no such entry"
        );
        assert_eq!(table.get(stored.customer_id).unwrap(), Some(stored.clone()));

        let mut invalid = stored.clone();
        invalid.service_results.push(service_result(
            CustomerDataDeletionService::Sensor,
            &[],
            CustomerDataDeletionStatus::InProgress,
            20,
        ));
        assert!(
            table
                .update(&stored, &invalid)
                .unwrap_err()
                .to_string()
                .starts_with("invalid customer deletion service result at index 1")
        );
        assert_eq!(table.get(stored.customer_id).unwrap(), Some(stored));
    }

    #[test]
    fn concurrent_adds_retry_with_the_latest_value() {
        const RESULTS_PER_SERVICE: i64 = 32;

        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let store = Arc::new(store);
        let customer_id = 3;
        store
            .customer_data_deletion_map()
            .insert(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));

        let handles = [
            CustomerDataDeletionService::Sensor,
            CustomerDataDeletionService::SemiSupervised,
        ]
        .into_iter()
        .map(|service| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || -> Result<()> {
                let table = store.customer_data_deletion_map();
                barrier.wait();
                for index in 0..RESULTS_PER_SERVICE {
                    let host_fqdn = format!("{service:?}-{index}.example");
                    table.add_service(
                        customer_id,
                        &service_result(
                            service,
                            &[&host_fqdn],
                            CustomerDataDeletionStatus::InProgress,
                            index,
                        ),
                    )?;
                }
                Ok(())
            })
        })
        .collect::<Vec<_>>();

        barrier.wait();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let stored = store
            .customer_data_deletion_map()
            .get(customer_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.service_results.len(),
            usize::try_from(RESULTS_PER_SERVICE * 2).unwrap()
        );
    }

    #[test]
    fn concurrent_updates_preserve_both_services() {
        const UPDATE_COUNT: i64 = 32;

        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let store = Arc::new(store);
        let customer_id = 4;
        store
            .customer_data_deletion_map()
            .insert(&CustomerDataDeletionJob::new(
                customer_id,
                vec![
                    service_result(
                        CustomerDataDeletionService::Sensor,
                        &["sensor.example"],
                        CustomerDataDeletionStatus::InProgress,
                        0,
                    ),
                    service_result(
                        CustomerDataDeletionService::SemiSupervised,
                        &["semi.example"],
                        CustomerDataDeletionStatus::InProgress,
                        0,
                    ),
                ],
            ))
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let services = [
            (CustomerDataDeletionService::Sensor, "sensor.example"),
            (CustomerDataDeletionService::SemiSupervised, "semi.example"),
        ];
        let handles = services
            .into_iter()
            .map(|(service, host_fqdn)| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || -> Result<()> {
                    let table = store.customer_data_deletion_map();
                    barrier.wait();
                    for index in 1..=UPDATE_COUNT {
                        table.update_service(
                            customer_id,
                            &service_result(
                                service,
                                &[host_fqdn],
                                CustomerDataDeletionStatus::Succeeded,
                                index,
                            ),
                        )?;
                    }
                    Ok(())
                })
            })
            .collect::<Vec<_>>();

        barrier.wait();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let stored = store
            .customer_data_deletion_map()
            .get(customer_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.service_results.len(), 2);
        assert!(stored.service_results.iter().all(|result| {
            result.status == CustomerDataDeletionStatus::Succeeded
                && result.requested_at == UPDATE_COUNT
        }));
    }

    #[test]
    fn jobs_persist_after_reopening_the_database() {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let job = CustomerDataDeletionJob::new(
            5,
            vec![service_result(
                CustomerDataDeletionService::Review,
                &["review.example", "review-2.example"],
                CustomerDataDeletionStatus::Succeeded,
                10,
            )],
        );
        {
            let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
            store.customer_data_deletion_map().put(&job).unwrap();
        }

        let reopened = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        assert_eq!(
            reopened
                .customer_data_deletion_map()
                .get(job.customer_id)
                .unwrap(),
            Some(job)
        );
        drop(permit);
    }

    #[test]
    fn new_job_has_no_policy_ids_or_abandoned_hosts() {
        let job = CustomerDataDeletionJob::new(
            1,
            vec![service_result(
                CustomerDataDeletionService::Review,
                &[],
                CustomerDataDeletionStatus::InProgress,
                1,
            )],
        );

        assert_eq!(job.customer_id, 1);
        assert_eq!(job.service_results.len(), 1);
        assert_eq!(job.periodic_time_series_ids, Vec::<String>::new());
        assert_eq!(job.abandoned_hosts, Vec::<String>::new());
        assert_eq!(job.endpoint_ids, Vec::<Uuid>::new());
    }

    #[test]
    fn stores_module_removal_results_one_per_host() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let customer_id = 20;
        let first = service_result(
            CustomerDataDeletionService::ModuleRemoval,
            &["a.example"],
            CustomerDataDeletionStatus::InProgress,
            1,
        );
        let second = service_result(
            CustomerDataDeletionService::ModuleRemoval,
            &["b.example"],
            CustomerDataDeletionStatus::InProgress,
            2,
        );
        table
            .insert(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
            .unwrap();
        table.add_service(customer_id, &first).unwrap();
        table.add_service(customer_id, &second).unwrap();

        let same_host = service_result(
            CustomerDataDeletionService::ModuleRemoval,
            &["a.example"],
            CustomerDataDeletionStatus::Failed,
            3,
        );
        assert!(same_host.matches(&first));
        assert!(!same_host.matches(&second));
        assert!(table.add_service(customer_id, &same_host).is_err());
        for host_fqdns in [&[][..], &["a.example", "b.example"][..]] {
            assert!(
                table
                    .add_service(
                        customer_id,
                        &service_result(
                            CustomerDataDeletionService::ModuleRemoval,
                            host_fqdns,
                            CustomerDataDeletionStatus::InProgress,
                            4,
                        ),
                    )
                    .is_err()
            );
        }

        let job = CustomerDataDeletionJob::new(customer_id, vec![first, second]);
        assert_eq!(table.get(customer_id).unwrap(), Some(job.clone()));
        table.put(&job).unwrap();
        assert_eq!(table.get(customer_id).unwrap(), Some(job));
    }

    #[test]
    fn accepts_a_review_result_without_hosts() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let customer_id = 21;
        let review = service_result(
            CustomerDataDeletionService::Review,
            &[],
            CustomerDataDeletionStatus::InProgress,
            1,
        );
        table
            .insert(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
            .unwrap();

        table.add_service(customer_id, &review).unwrap();

        assert_eq!(
            table.get(customer_id).unwrap(),
            Some(CustomerDataDeletionJob::new(customer_id, vec![review]))
        );
    }

    #[test]
    fn identifies_data_store_results_by_server_name() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let customer_id = 22;
        table
            .insert(&CustomerDataDeletionJob::new(customer_id, Vec::new()))
            .unwrap();
        let first = service_result(
            CustomerDataDeletionService::DataStore,
            &["001.giganto.a.example"],
            CustomerDataDeletionStatus::InProgress,
            1,
        );
        let second = service_result(
            CustomerDataDeletionService::DataStore,
            &["002.giganto.a.example"],
            CustomerDataDeletionStatus::InProgress,
            2,
        );
        table.add_service(customer_id, &first).unwrap();
        table.add_service(customer_id, &second).unwrap();

        let same_server = service_result(
            CustomerDataDeletionService::DataStore,
            &["001.giganto.a.example"],
            CustomerDataDeletionStatus::Succeeded,
            3,
        );
        assert!(same_server.matches(&first));
        assert!(!same_server.matches(&second));
        assert!(table.add_service(customer_id, &same_server).is_err());
        // A Sensor result for the same name is a different result.
        assert!(
            !service_result(
                CustomerDataDeletionService::Sensor,
                &["001.giganto.a.example"],
                CustomerDataDeletionStatus::InProgress,
                1,
            )
            .matches(&first)
        );
        for host_fqdns in [
            &[][..],
            &["001.giganto.a.example", "002.giganto.a.example"][..],
        ] {
            assert!(
                table
                    .add_service(
                        customer_id,
                        &service_result(
                            CustomerDataDeletionService::DataStore,
                            host_fqdns,
                            CustomerDataDeletionStatus::InProgress,
                            4,
                        ),
                    )
                    .is_err()
            );
        }

        assert_eq!(
            table.get(customer_id).unwrap().unwrap().service_results,
            vec![first, second]
        );
    }

    fn job_with_data_store(customer_id: u32) -> CustomerDataDeletionJob {
        CustomerDataDeletionJob {
            customer_id,
            service_results: vec![
                service_result(
                    CustomerDataDeletionService::Review,
                    &["a.example", "b.example"],
                    CustomerDataDeletionStatus::Succeeded,
                    1,
                ),
                service_result(
                    CustomerDataDeletionService::DataStore,
                    &["001.giganto.b.example"],
                    CustomerDataDeletionStatus::InProgress,
                    2,
                ),
                service_result(
                    CustomerDataDeletionService::ModuleRemoval,
                    &["a.example"],
                    CustomerDataDeletionStatus::Failed,
                    3,
                ),
                service_result(
                    CustomerDataDeletionService::ModuleRemoval,
                    &["b.example"],
                    CustomerDataDeletionStatus::Failed,
                    4,
                ),
            ],
            periodic_time_series_ids: vec!["3".to_owned(), "10".to_owned()],
            abandoned_hosts: vec!["a.example".to_owned()],
            endpoint_ids: vec![Uuid::from_u128(1), Uuid::from_u128(0x0102)],
            sensor_periods: vec![
                CustomerSensorPeriods {
                    sensor: "piglet.a.example".to_owned(),
                    periods: vec![
                        CustomerSensorPart {
                            start: None,
                            end: Some(10),
                        },
                        CustomerSensorPart {
                            start: Some(20),
                            end: None,
                        },
                    ],
                },
                CustomerSensorPeriods {
                    sensor: "piglet.b.example".to_owned(),
                    periods: vec![CustomerSensorPart {
                        start: Some(-5),
                        end: Some(i64::MAX),
                    }],
                },
            ],
        }
    }

    #[test]
    fn stores_policy_ids_and_abandoned_hosts_with_the_results() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let job = job_with_data_store(23);
        table.insert(&job).unwrap();
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job.clone()));

        let key = job.customer_id.to_be_bytes();
        let stored = table.map.db.get_cf(table.map.cf, key).unwrap().unwrap();
        assert_eq!(
            stored,
            super::super::serialize(&(
                &job.service_results,
                &job.periodic_time_series_ids,
                &job.abandoned_hosts,
                &job.endpoint_ids,
                &job.sensor_periods,
            ))
            .unwrap()
        );

        let data_store = CustomerDataDeletionServiceResult {
            status: CustomerDataDeletionStatus::Succeeded,
            requested_at: 20,
            completed_at: Some(30),
            ..job.service_results.get(1).unwrap().clone()
        };
        table.update_service(job.customer_id, &data_store).unwrap();
        let mut expected = job.clone();
        *expected.service_results.get_mut(1).unwrap() = data_store;
        assert_eq!(table.get(job.customer_id).unwrap(), Some(expected.clone()));

        table
            .add_service(
                job.customer_id,
                &service_result(
                    CustomerDataDeletionService::Sensor,
                    &["b.example"],
                    CustomerDataDeletionStatus::InProgress,
                    40,
                ),
            )
            .unwrap();
        let stored = table.get(job.customer_id).unwrap().unwrap();
        assert_eq!(
            stored.periodic_time_series_ids,
            job.periodic_time_series_ids
        );
        assert_eq!(stored.abandoned_hosts, job.abandoned_hosts);
        assert_eq!(
            stored.service_results.get(..4),
            Some(expected.service_results.as_slice())
        );
    }

    #[test]
    fn conditionally_updates_policy_ids() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = job_with_data_store(24);
        table.insert(&old).unwrap();

        let mut new = old.clone();
        new.periodic_time_series_ids = vec!["3".to_owned(), "10".to_owned(), "12".to_owned()];
        table.update(&old, &new).unwrap();
        assert_eq!(table.get(old.customer_id).unwrap(), Some(new.clone()));

        // The stored lists are no longer `old`'s.
        let mut stale_ids = new.clone();
        stale_ids.periodic_time_series_ids = vec!["3".to_owned()];
        assert_eq!(
            table.update(&old, &stale_ids).unwrap_err().to_string(),
            "old value mismatch"
        );
        let mut stale_hosts = new.clone();
        stale_hosts.abandoned_hosts = Vec::new();
        assert_eq!(
            table.update(&stale_hosts, &new).unwrap_err().to_string(),
            "old value mismatch"
        );
        assert_eq!(table.get(old.customer_id).unwrap(), Some(new));
    }

    #[test]
    fn validates_abandoned_hosts_on_update() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = job_with_data_store(25);
        table.insert(&old).unwrap();

        for abandoned_hosts in [
            &["b.example", "a.example"][..],
            &["a.example", "a.example"][..],
            &["c.example"][..],
            &["001.giganto.b.example"][..],
        ] {
            let mut new = old.clone();
            new.abandoned_hosts = abandoned_hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect();
            assert!(table.update(&old, &new).is_err(), "{abandoned_hosts:?}");
            assert!(table.give_up(&old, &new).is_err(), "{abandoned_hosts:?}");
        }

        // Without a Review result no host can be given up.
        let mut no_review = old.clone();
        no_review.service_results.remove(0);
        assert!(table.update(&old, &no_review).is_err());
        no_review.abandoned_hosts.clear();
        table.update(&old, &no_review).unwrap();
        assert_eq!(table.get(old.customer_id).unwrap(), Some(no_review));
    }

    #[test]
    fn stores_abandoned_hosts_outside_review_without_job_check() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let mut job = job_with_data_store(29);
        job.abandoned_hosts = vec!["c.example".to_owned(), "a.example".to_owned()];

        table.insert(&job).unwrap();
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job.clone()));
        table.put(&job).unwrap();
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job.clone()));

        // `add_service` skips the job-level check but still validates the result.
        let sensor = service_result(
            CustomerDataDeletionService::Sensor,
            &["a.example"],
            CustomerDataDeletionStatus::InProgress,
            5,
        );
        table.add_service(job.customer_id, &sensor).unwrap();
        assert!(
            table
                .add_service(
                    job.customer_id,
                    &service_result(
                        CustomerDataDeletionService::Sensor,
                        &[],
                        CustomerDataDeletionStatus::InProgress,
                        6,
                    ),
                )
                .is_err()
        );
        job.service_results.push(sensor);
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job.clone()));

        // `update` and `give_up` run it.
        assert!(table.update(&job, &job).is_err());
        assert!(table.give_up(&job, &job).is_err());
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job));
    }

    #[test]
    fn gives_up_hosts_with_results_and_policy_ids_in_one_write() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = job_with_data_store(26);
        table.insert(&old).unwrap();

        let mut new = old.clone();
        new.abandoned_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
        new.periodic_time_series_ids = vec!["3".to_owned(), "10".to_owned(), "11".to_owned()];
        for (index, result) in new.service_results.iter_mut().enumerate() {
            result.status = CustomerDataDeletionStatus::InProgress;
            result.requested_at = 100 + i64::try_from(index).unwrap();
            result.completed_at = None;
            result.error = None;
        }
        table.give_up(&old, &new).unwrap();
        assert_eq!(table.get(old.customer_id).unwrap(), Some(new.clone()));

        // `old` is now stale.
        assert_eq!(
            table.give_up(&old, &new).unwrap_err().to_string(),
            "old value mismatch"
        );
        assert_eq!(table.get(old.customer_id).unwrap(), Some(new));
    }

    #[test]
    fn refuses_invalid_give_ups_without_modifying_database() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = job_with_data_store(27);
        table.insert(&old).unwrap();
        let give_up_b = || {
            let mut new = old.clone();
            new.abandoned_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
            new
        };

        let mut stale = old.clone();
        stale.periodic_time_series_ids.push("11".to_owned());
        let mut outside_review = old.clone();
        outside_review.abandoned_hosts = vec!["a.example".to_owned(), "c.example".to_owned()];
        let mut dropped_host = old.clone();
        dropped_host.abandoned_hosts = vec!["b.example".to_owned()];
        let mut wrong_customer = give_up_b();
        wrong_customer.customer_id += 1;
        let mut other_service = give_up_b();
        other_service.service_results.get_mut(1).unwrap().service =
            CustomerDataDeletionService::Sensor;
        let mut other_host = give_up_b();
        other_host.service_results.get_mut(3).unwrap().host_fqdns = vec!["c.example".to_owned()];
        let mut reordered = give_up_b();
        reordered.service_results.swap(2, 3);
        let mut removed = give_up_b();
        removed.service_results.pop();
        let mut added_module_removal = give_up_b();
        added_module_removal.service_results.push(service_result(
            CustomerDataDeletionService::ModuleRemoval,
            &["c.example"],
            CustomerDataDeletionStatus::InProgress,
            5,
        ));

        for (case, given_old, new) in [
            ("stale", &stale, give_up_b()),
            ("outside_review", &old, outside_review),
            ("dropped_host", &old, dropped_host),
            ("wrong_customer", &old, wrong_customer),
            ("other_service", &old, other_service),
            ("other_host", &old, other_host),
            ("reordered", &old, reordered),
            ("removed", &old, removed),
            ("added_module_removal", &old, added_module_removal),
        ] {
            assert!(
                table.give_up(given_old, &new).is_err(),
                "{case} must be refused"
            );
            assert_eq!(
                table.get(old.customer_id).unwrap().as_ref(),
                Some(&old),
                "{case} must change nothing"
            );
            assert_eq!(table.get(old.customer_id + 1).unwrap(), None);
        }
    }

    #[test]
    fn give_up_adds_no_module_removal_results() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = CustomerDataDeletionJob::new(
            28,
            vec![
                service_result(
                    CustomerDataDeletionService::Review,
                    &["a.example", "b.example"],
                    CustomerDataDeletionStatus::Succeeded,
                    1,
                ),
                service_result(
                    CustomerDataDeletionService::Sensor,
                    &["a.example"],
                    CustomerDataDeletionStatus::Failed,
                    2,
                ),
            ],
        );
        table.insert(&old).unwrap();

        let mut new = old.clone();
        new.abandoned_hosts = vec!["a.example".to_owned()];
        for host in ["a.example", "b.example"] {
            new.service_results.push(service_result(
                CustomerDataDeletionService::ModuleRemoval,
                &[host],
                CustomerDataDeletionStatus::InProgress,
                3,
            ));
        }

        assert!(table.give_up(&old, &new).is_err());
        assert_eq!(table.get(old.customer_id).unwrap(), Some(old));
    }

    #[test]
    fn fixed_lists_round_trip_and_survive_service_writes() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let job = job_with_data_store(29);
        table.insert(&job).unwrap();
        assert_eq!(table.get(job.customer_id).unwrap(), Some(job.clone()));
        let listed = table
            .iter(Direction::Forward, None)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(listed, vec![job.clone()]);

        let sensor = service_result(
            CustomerDataDeletionService::Sensor,
            &["a.example"],
            CustomerDataDeletionStatus::InProgress,
            5,
        );
        table.add_service(job.customer_id, &sensor).unwrap();
        let finished = CustomerDataDeletionServiceResult {
            status: CustomerDataDeletionStatus::Succeeded,
            completed_at: Some(6),
            ..sensor
        };
        table.update_service(job.customer_id, &finished).unwrap();
        let stored = table.get(job.customer_id).unwrap().unwrap();
        assert_eq!(stored.endpoint_ids, job.endpoint_ids);
        assert_eq!(stored.sensor_periods, job.sensor_periods);
        assert_eq!(stored.service_results.last(), Some(&finished));
    }

    #[test]
    fn update_and_give_up_refuse_a_change_of_the_fixed_lists() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let old = job_with_data_store(30);
        table.insert(&old).unwrap();

        let mut added = old.clone();
        added.endpoint_ids.push(Uuid::from_u128(0x0103));
        let mut removed = old.clone();
        removed.endpoint_ids.pop();
        let mut cleared = old.clone();
        cleared.endpoint_ids.clear();
        let edited = |edit: fn(&mut Vec<CustomerSensorPeriods>)| {
            let mut new = old.clone();
            edit(&mut new.sensor_periods);
            new
        };
        for (case, mut new) in [
            ("added", added),
            ("removed", removed),
            ("cleared", cleared),
            ("sensor removed", edited(|sensors| sensors.truncate(1))),
            ("sensors cleared", edited(Vec::clear)),
            (
                "sensor renamed",
                edited(|sensors| sensors[0].sensor.push('x')),
            ),
            (
                "period removed",
                edited(|sensors| sensors[0].periods.truncate(1)),
            ),
            (
                "period ended",
                edited(|sensors| sensors[0].periods[1].end = Some(30)),
            ),
        ] {
            assert!(table.update(&old, &new).is_err(), "{case} must be refused");
            new.abandoned_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
            assert!(table.give_up(&old, &new).is_err(), "{case} must be refused");
            assert_eq!(
                table.get(old.customer_id).unwrap().as_ref(),
                Some(&old),
                "{case} must change nothing"
            );
        }

        // The same list is accepted.
        let mut new = old.clone();
        new.periodic_time_series_ids.push("11".to_owned());
        table.update(&old, &new).unwrap();
        let mut given_up = new.clone();
        given_up.abandoned_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
        table.give_up(&new, &given_up).unwrap();
        assert_eq!(table.get(old.customer_id).unwrap(), Some(given_up));
    }

    /// Changes the service results of the stored job `old` to `results` by the
    /// method named `method`. The last result is the one that is changed or new.
    fn change(
        store: &Store,
        method: &str,
        old: &CustomerDataDeletionJob,
        results: &[CustomerDataDeletionServiceResult],
    ) -> Result<()> {
        let table = store.customer_data_deletion_map();
        let mut new = old.clone();
        new.service_results = results.to_vec();
        let last = results.last().unwrap();
        match method {
            "update" => table.update(old, &new),
            "give_up" => table.give_up(old, &new),
            "add_service" => table.add_service(old.customer_id, last),
            "update_service" => table.update_service(old.customer_id, last),
            _ => unreachable!("{method}"),
        }
    }

    #[test]
    fn a_finished_job_with_an_open_period_does_not_become_unfinished() {
        let (_permit, _db_dir, _backup_dir, store) = setup_store();
        let table = store.customer_data_deletion_map();
        let review = |status| {
            let hosts = ["review.example"];
            service_result(CustomerDataDeletionService::Review, &hosts, status, 1)
        };
        let sensor = |status| {
            let hosts = ["a.example"];
            service_result(CustomerDataDeletionService::Sensor, &hosts, status, 1)
        };
        let period = |start, end| CustomerSensorPeriods {
            sensor: "piglet.a.example".to_owned(),
            periods: vec![CustomerSensorPart { start, end }],
        };
        let open = vec![period(None, Some(5)), period(Some(5), None)];
        let done = review(CustomerDataDeletionStatus::Succeeded);
        let changing = ["update", "give_up", "update_service"].as_slice();
        let adding = ["update", "add_service"].as_slice();

        for status in [
            CustomerDataDeletionStatus::InProgress,
            CustomerDataDeletionStatus::Failed,
        ] {
            for (methods, before, after) in [
                (changing, vec![done.clone()], vec![review(status)]),
                (
                    adding,
                    vec![done.clone()],
                    vec![done.clone(), sensor(status)],
                ),
                // A job without any result is finished, too.
                (adding, Vec::new(), vec![review(status)]),
            ] {
                let mut job = CustomerDataDeletionJob::new(7, before);
                for method in methods {
                    job.sensor_periods.clone_from(&open);
                    table.put(&job).unwrap();
                    let error = change(&store, method, &job, &after).unwrap_err();
                    assert_eq!(
                        error.downcast_ref(),
                        Some(&CustomerDeletionFinished { customer_id: 7 }),
                        "{method}: {error:#}"
                    );
                    assert_eq!(table.get(7).unwrap().as_ref(), Some(&job), "{method}");

                    for periods in [Vec::new(), vec![period(None, Some(5))]] {
                        job.sensor_periods = periods;
                        table.put(&job).unwrap();
                        change(&store, method, &job, &after).unwrap();
                        assert_eq!(table.get(7).unwrap().unwrap().service_results, after);
                    }
                }
            }
        }

        // One that stays finished can change, and one that is not finished.
        let failed = review(CustomerDataDeletionStatus::Failed);
        let again = review(CustomerDataDeletionStatus::InProgress);
        let added = sensor(CustomerDataDeletionStatus::Succeeded);
        for (methods, before, after) in [
            (adding, &done, vec![done.clone(), added]),
            (
                adding,
                &failed,
                vec![
                    failed.clone(),
                    sensor(CustomerDataDeletionStatus::InProgress),
                ],
            ),
            (changing, &failed, vec![again]),
            (changing, &failed, vec![done.clone()]),
        ] {
            let mut job = CustomerDataDeletionJob::new(7, vec![before.clone()]);
            job.sensor_periods.clone_from(&open);
            for method in methods {
                table.put(&job).unwrap();
                change(&store, method, &job, &after).unwrap();
                assert_eq!(table.get(7).unwrap().unwrap().service_results, after);
            }
        }
    }
}
