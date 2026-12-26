//! Whose a sensor is now, and since when.
//!
//! The state device identification keeps by the name of a sensor alone, such as
//! its cursors and its last record time, is that of the customer the sensor
//! belongs to now, and tells nothing of the time before it did. That a site or a
//! channel of a customer still names the sensor does not make it that customer's.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use super::{CustomerSensors, Dai, Snapshot};
use crate::tables::sensor_customer::{LatestCustomer, SensorCustomerTable};

/// The customer each sensor name belongs to now, as one snapshot holds it.
///
/// It is the customer whose node gives the name. If none does, it is that of the
/// latest entry of the name in `sensor_customers`, and nobody if that entry has
/// no customer. A name with neither belongs to whoever names it.
#[derive(Debug, Default)]
pub(super) struct SensorOwners {
    given: CustomerSensors,
    latest: BTreeMap<String, LatestCustomer>,
}

impl SensorOwners {
    /// Returns whether `sensor` belongs to `customer` now, for a customer that
    /// has a reason to name it.
    pub(super) fn belongs_to(&self, sensor: &str, customer: u32) -> bool {
        match self.given.customer(sensor) {
            Some(owner) => owner == customer,
            None => self
                .latest
                .get(sensor)
                .is_none_or(|latest| latest.customer_id == Some(customer)),
        }
    }

    /// Returns whether `sensor` belongs to a customer other than `customer` now.
    pub(super) fn is_of_another(&self, sensor: &str, customer: u32) -> bool {
        self.given
            .customer(sensor)
            .or_else(|| self.latest.get(sensor)?.customer_id)
            .is_some_and(|owner| owner != customer)
    }

    /// Returns since when `sensor` belongs to the customer it belongs to now;
    /// `i64::MIN` if no other time is known before.
    pub(super) fn since(&self, sensor: &str) -> i64 {
        self.latest
            .get(sensor)
            .map_or(i64::MIN, |latest| latest.since)
    }

    /// Returns the sensors the node table gives `customer` alone, in name order.
    pub(super) fn given_to(&self, customer: u32) -> impl Iterator<Item = &str> {
        self.given
            .iter()
            .filter(move |(_, owner)| *owner == customer)
            .map(|(name, _)| name)
    }

    /// Returns the sensors that belong to `customer` now by their latest entry
    /// alone, since no node gives them, in name order.
    pub(super) fn left_to(&self, customer: u32) -> impl Iterator<Item = &str> {
        self.latest
            .iter()
            .filter(move |(name, latest)| {
                latest.customer_id == Some(customer) && self.given.customer(name).is_none()
            })
            .map(|(name, _)| name.as_str())
    }
}

impl Dai<'_> {
    /// Returns whose each sensor is as `snapshot` holds it, where the nodes give
    /// the (customer, name) pairs `given`. It reads the history once.
    pub(super) fn sensor_owners_in(
        &self,
        snapshot: &Snapshot<'_, impl rocksdb::DBAccess>,
        given: BTreeSet<(u32, String)>,
    ) -> Result<SensorOwners> {
        let histories = SensorCustomerTable::open(self.db)
            .context("the table of the sensors' customers must be present")?;
        Ok(SensorOwners {
            given: CustomerSensors::new(given),
            latest: histories.latest_in_snapshot(snapshot)?,
        })
    }
}
