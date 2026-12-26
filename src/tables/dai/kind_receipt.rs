//! When observations of each sensor and kind were last received, and for which
//! customer.
//!
//! A `dai sensor kind receipts` row is keyed by the name of the sensor and the
//! kind, and a sensor name can move to another customer. So the row names the
//! customer its observations were stored for, and whoever reads one for another
//! customer finds nothing: a time from the network of one customer is never
//! shown to another.
//!
//! A move leaves the rows as they are. The first receipt of a kind for the new
//! customer overwrites the row of that kind only, so if the sensor returns, the
//! earlier customer has no time of that kind until it is received again, and has
//! its own times of the others back.

use anyhow::Result;
use review_protocol::types::DaiObservationKind;
use serde::{Deserialize, Serialize};

use super::{
    CustomerSensors, Dai, DaiRead, Txn,
    cursor::{decode_pair_key, pair_key},
    sensor_key,
};

/// The value of a `dai sensor kind receipts` row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct KindReceiptRow {
    /// The customer the observations were stored for.
    pub(super) customer_id: u32,
    /// When they were stored.
    pub(super) time: i64,
}

/// The last receipt of a kind's observations of a sensor, as
/// [`Store::dai_sensor_kind_receipts`](crate::Store::dai_sensor_kind_receipts)
/// returns it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSensorKindReceipt {
    pub sensor: String,
    pub kind: DaiObservationKind,
    /// The latest time observations of the kind were stored for the customer,
    /// in nanoseconds since the UNIX epoch.
    pub time: i64,
}

impl Dai<'_> {
    /// Stores, within `txn`, that observations of (`sensor`, `kind`) were stored
    /// for the customer at `time`.
    pub(super) fn put_kind_receipt(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        kind: DaiObservationKind,
        row: KindReceiptRow,
    ) -> Result<()> {
        let key = pair_key(sensor, kind);
        // Read for update, so that two stores at the same time conflict.
        Self::get_row::<KindReceiptRow>(txn, &self.sensor_kind_receipts, &key)?;
        Self::put_row(txn, &self.sensor_kind_receipts, &key, &row)
    }

    /// Returns when observations of (`sensor`, `kind`) were last stored for the
    /// customer as `reader` sees it, or `None` if they never were or the last
    /// ones were stored for another customer.
    pub(super) fn kind_receipt_in(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        sensor: &str,
        kind: DaiObservationKind,
    ) -> Result<Option<i64>> {
        let row: Option<KindReceiptRow> =
            Self::value_in(reader, &self.sensor_kind_receipts, &pair_key(sensor, kind))?;
        Ok(row
            .filter(|row| row.customer_id == customer)
            .map(|row| row.time))
    }

    /// Returns the last receipts of the customer's sensors, as
    /// [`Store::dai_sensor_kind_receipts`](crate::Store::dai_sensor_kind_receipts)
    /// describes.
    pub(crate) fn kind_receipts(&self, customer: u32) -> Result<Vec<DaiSensorKindReceipt>> {
        let snapshot = self.db.snapshot();
        let sensors = CustomerSensors::new(self.nodes()?.sensor_names_in_snapshot(&snapshot)?);
        let mut receipts = Vec::new();
        for (name, _) in sensors.iter().filter(|(_, owner)| *owner == customer) {
            // The rows of a sensor are in the order of their kind numbers.
            for (key, value) in
                Self::scan(&self.sensor_kind_receipts, &snapshot, &sensor_key(name))?
            {
                let row: KindReceiptRow = super::super::deserialize(&value)?;
                if row.customer_id == customer {
                    let (sensor, kind) = decode_pair_key(&key)?;
                    receipts.push(DaiSensorKindReceipt {
                        sensor,
                        kind,
                        time: row.time,
                    });
                }
            }
        }
        Ok(receipts)
    }

    /// Deletes the receipts that name the customer, of whatever sensor.
    ///
    /// A sensor that moved to another customer can have some, and no list of the
    /// customer's sensors has to name it.
    pub(super) fn delete_receipts_naming(&self, customer: u32) -> Result<()> {
        self.delete_where(&self.sensor_kind_receipts, |_, value| {
            Ok(super::super::deserialize::<KindReceiptRow>(value)?.customer_id == customer)
        })
    }
}
