//! The `dai software products` family, keyed by (customer, device, canonical
//! product), holds versions and their distinct (side, source, text) sources,
//! with the pack version. Ordered collections make repeated computations
//! byte-identical. Seen times stay in the software table and are read from
//! the detail's snapshot, so widening a sighting needs no rebuild.
//!
//! Every classification computation rebuilds these rows in its transaction.
//! Its classification row is already read for update before scanning inputs,
//! which serializes additions, retention and merges without a separate lock.
//! The preview uses `classify_with` and never reaches this write path.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Dai, KeyReader, KeyWriter, Snapshot, Txn,
    device::{SeenTimes, decode_software_key, device_prefix, software_key},
    device_read::{
        DaiSoftwareProduct, DaiSoftwareProductVersion, side_from_number, source_from_number,
    },
};
use crate::classification::{ClassificationTables, Matcher, PackVersion};

#[derive(Deserialize, Serialize)]
struct ProductRow {
    pack_version: Option<PackVersion>,
    versions: BTreeMap<Option<String>, BTreeSet<ProductSource>>,
}

/// Only the identity of the source row; sightings stay in the software table.
#[derive(Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
struct ProductSource {
    side: u8,
    source: u8,
    text: String,
}

impl Dai<'_> {
    pub(super) fn clear_software_products(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<()> {
        for (key, _) in Self::scan(
            &self.software_products,
            txn,
            &device_prefix(customer, device),
        )? {
            Self::delete_row(txn, &self.software_products, &key)?;
        }
        Ok(())
    }

    pub(super) fn rebuild_software_products(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        matcher: &Matcher,
    ) -> Result<()> {
        self.clear_software_products(txn, customer, device)?;
        let mut products: BTreeMap<String, ProductRow> = BTreeMap::new();
        for (key, _) in Self::scan(&self.software, txn, &device_prefix(customer, device))? {
            let (_, side, source, text) = decode_software_key(&key)?;
            for (product, version) in matcher.software_products(
                side_from_number(side)?,
                source_from_number(source)?,
                &text,
            ) {
                products
                    .entry(product)
                    .or_insert_with(|| ProductRow {
                        pack_version: matcher.tables().version(),
                        versions: BTreeMap::new(),
                    })
                    .versions
                    .entry(version)
                    .or_default()
                    .insert(ProductSource {
                        side,
                        source,
                        text: text.clone(),
                    });
            }
        }
        for (name, row) in products {
            let key = KeyWriter::default()
                .u32(customer)
                .uuid(device)
                .str(&name)
                .finish();
            Self::put_row(txn, &self.software_products, &key, &row)?;
        }
        Ok(())
    }

    pub(super) fn device_software_products(
        &self,
        snapshot: &Snapshot<'_>,
        prefix: &[u8],
        tables: &ClassificationTables,
    ) -> Result<Vec<DaiSoftwareProduct>> {
        let mut products = Vec::new();
        for (key, value) in Self::scan(&self.software_products, snapshot, prefix)? {
            let mut reader = KeyReader::new(&key);
            let customer = reader.u32()?;
            let device = reader.uuid()?;
            let name = reader.str()?;
            reader.finish()?;
            let row: ProductRow = super::super::deserialize(&value)?;
            let mut versions = Vec::new();
            for (version, sources) in row.versions {
                let mut times: Option<(i64, i64)> = None;
                for source in sources {
                    let source_key =
                        software_key(customer, device, source.side, source.source, &source.text);
                    if let Some(row) =
                        Self::value_in::<SeenTimes>(snapshot, &self.software, &source_key)?
                    {
                        times = Some(
                            times.map_or((row.first_seen, row.last_seen), |(first, last)| {
                                (first.min(row.first_seen), last.max(row.last_seen))
                            }),
                        );
                    }
                }
                if let Some((first_seen, last_seen)) = times {
                    versions.push(DaiSoftwareProductVersion {
                        version,
                        first_seen,
                        last_seen,
                    });
                }
            }
            versions.sort_unstable_by(|a, b| {
                b.last_seen
                    .cmp(&a.last_seen)
                    .then_with(|| a.version.is_none().cmp(&b.version.is_none()))
                    .then_with(|| a.version.cmp(&b.version))
            });
            let display = tables
                .products()
                .iter()
                .find(|product| product.name == name)
                .and_then(|product| product.display.clone())
                .unwrap_or_else(|| name.clone());
            products.push(DaiSoftwareProduct {
                name,
                display,
                versions,
            });
        }
        products.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(products)
    }
}
