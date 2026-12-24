//! The reads of what the hosts of a device report: their details, the software
//! installed on them and the ports they listen on.
//!
//! Each answers from one snapshot with the tables as they are stored, usable or
//! not. No error message here holds a text of a table.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Result, bail};
use review_protocol::types::{
    DaiHostHardwareRow, DaiHostOsRow, DaiHostRows, DaiHostTable, DaiHostTableId,
};
use thiserror::Error;
use uuid::Uuid;

use super::{
    Dai, DaiPage, DaiPageRequest, DaiRead, Snapshot,
    device::{DeviceRow, device_key},
    device_read::page,
};

/// The most rows one [`Store::dai_device_software`](crate::Store::dai_device_software)
/// or [`Store::dai_device_ports`](crate::Store::dai_device_ports) call returns.
pub const DAI_HOST_READ_MAX_LIMIT: usize = 500;

/// A refusal of a read of a host state table of a device, returned inside
/// `anyhow::Error` so callers can use `downcast_ref`.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum DaiHostReadError {
    /// The limit is not between 1 and [`DAI_HOST_READ_MAX_LIMIT`].
    #[error("a read of host rows returns 1 to {DAI_HOST_READ_MAX_LIMIT} rows, not {limit}")]
    InvalidLimit { limit: usize },
}

/// A host of a device: an endpoint on it with what it reports of its host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiDeviceHost {
    pub endpoint: Uuid,
    /// The host name sent with the table of the endpoint that was taken last,
    /// of whatever kind; `None` if no table is stored or the name is empty.
    pub host_name: Option<String>,
    /// The os table; `None` if it was never received.
    pub os: Option<DaiHostTableRows<DaiHostOsRow>>,
    /// The hardware table; `None` if it was never received.
    pub hardware: Option<DaiHostTableRows<DaiHostHardwareRow>>,
    /// Whether the stored classification of the device was computed with the
    /// self-report of this endpoint; see
    /// [`DaiDeviceClassification`](crate::DaiDeviceClassification).
    pub is_self_report: bool,
}

/// The rows of a stored host state table, as they were reported.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostTableRows<T> {
    pub rows: Vec<T>,
    /// The latest time the endpoint is known to have had this content, in
    /// nanoseconds since the UNIX epoch.
    pub confirmed_at: i64,
    /// Whether rows or text may be missing.
    pub partial: bool,
}

/// An endpoint of a device with a stored table of the kind that is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DaiHostTableSource {
    pub endpoint: Uuid,
    /// The latest time the endpoint is known to have had the content of the
    /// table, in nanoseconds since the UNIX epoch.
    pub confirmed_at: i64,
    /// Whether rows or text may be missing.
    pub partial: bool,
}

/// A page of the rows the hosts of a device report of one kind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostPage<T> {
    /// Every endpoint of the device whose table is stored, in id order, also
    /// one without rows or without any that match.
    pub tables: Vec<DaiHostTableSource>,
    pub page: DaiPage<T>,
}

/// A program installed on a host of a device.
///
/// It is its own place in the list, to page from: a list is ordered by the name
/// ignoring case, then by the name, the version, the publisher and the endpoint,
/// an absent text first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostSoftware {
    pub endpoint: Uuid,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
}

impl DaiHostSoftware {
    fn key(&self) -> impl Ord + use<> {
        (
            self.name.to_lowercase(),
            self.name.clone(),
            self.version.clone(),
            self.publisher.clone(),
            self.endpoint,
        )
    }
}

/// A port a host of a device listens on.
///
/// It is its own place in the list, to page from: a list is ordered by the port,
/// then by the protocol, the address, the process name and the endpoint, an
/// absent name first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiHostPort {
    pub endpoint: Uuid,
    /// The transport protocol, as the endpoint's own text.
    pub protocol: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    /// The file name of the listening process.
    pub process_name: Option<String>,
}

impl DaiHostPort {
    fn key(&self) -> impl Ord + use<> {
        (
            self.port,
            self.protocol.clone(),
            self.address,
            self.process_name.clone(),
            self.endpoint,
        )
    }
}

/// Returns the page `request` selects of `rows`, ordered by `key`, those with
/// one key once.
fn distinct_page<K: Ord, T>(
    rows: Vec<T>,
    key: impl Fn(&T) -> K,
    request: &DaiPageRequest<T>,
) -> DaiPage<T> {
    let rows: BTreeMap<K, T> = rows.into_iter().map(|row| (key(&row), row)).collect();
    page(
        rows.into_iter().collect(),
        &DaiPageRequest {
            from: request.from.as_ref().map(key),
            direction: request.direction,
            limit: request.limit,
        },
    )
}

fn check_limit(limit: usize) -> Result<(), DaiHostReadError> {
    if (1..=DAI_HOST_READ_MAX_LIMIT).contains(&limit) {
        Ok(())
    } else {
        Err(DaiHostReadError::InvalidLimit { limit })
    }
}

impl Dai<'_> {
    /// Returns the current device `device` names and its endpoints, in id
    /// order, as `snapshot` holds them, or `None` if it names no device of the
    /// customer.
    pub(super) fn endpoints_of_device(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<(Uuid, Vec<Uuid>)>> {
        let Some(current) = self.current_device_in(snapshot, customer, device)? else {
            return Ok(None);
        };
        let key = device_key(customer, current);
        let Some(row) = Self::value_in::<DeviceRow>(snapshot, &self.devices, &key)? else {
            return Ok(None);
        };
        let mut endpoints = row.endpoints()?;
        endpoints.sort_unstable();
        Ok(Some((current, endpoints)))
    }

    /// Returns the stored tables `table` of `endpoints` as `snapshot` holds
    /// them, each with its rows.
    fn tables_of(
        &self,
        snapshot: &Snapshot<'_>,
        customer: u32,
        endpoints: &[Uuid],
        table: DaiHostTable,
    ) -> Result<Vec<(DaiHostTableSource, DaiHostRows)>> {
        let mut tables = Vec::new();
        for &endpoint in endpoints {
            let id = DaiHostTableId { endpoint, table };
            if let Some(head) = self.host_table_head_seen_by(snapshot, customer, id)? {
                let source = DaiHostTableSource {
                    endpoint,
                    confirmed_at: head.confirmed_at,
                    partial: head.partial,
                };
                tables.push((source, self.host_table_rows(snapshot, customer, id)?));
            }
        }
        Ok(tables)
    }

    /// Returns the hosts of the device `device` names, as
    /// [`Store::dai_device_hosts`](crate::Store::dai_device_hosts) describes.
    pub(crate) fn device_hosts(
        &self,
        customer: u32,
        device: Uuid,
    ) -> Result<Option<Vec<DaiDeviceHost>>> {
        let snapshot = self.db.snapshot();
        let Some((current, endpoints)) = self.endpoints_of_device(&snapshot, customer, device)?
        else {
            return Ok(None);
        };
        let in_use = self
            .classification_in(&snapshot, customer, current)?
            .self_report;
        let mut hosts = Vec::new();
        for endpoint in endpoints {
            let host_name = self
                .host_table_heads(&snapshot, customer, endpoint)?
                .into_iter()
                .max_by_key(|head| head.taken_at)
                .map(|head| head.host_name)
                .filter(|name| !name.is_empty());
            let mut host = DaiDeviceHost {
                endpoint,
                host_name,
                os: None,
                hardware: None,
                is_self_report: in_use == Some(endpoint),
            };
            for table in [DaiHostTable::Os, DaiHostTable::Hardware] {
                for (source, rows) in self.tables_of(&snapshot, customer, &[endpoint], table)? {
                    let DaiHostTableSource {
                        confirmed_at,
                        partial,
                        ..
                    } = source;
                    match rows {
                        DaiHostRows::Os(rows) => {
                            host.os = Some(DaiHostTableRows {
                                rows,
                                confirmed_at,
                                partial,
                            });
                        }
                        DaiHostRows::Hardware(rows) => {
                            host.hardware = Some(DaiHostTableRows {
                                rows,
                                confirmed_at,
                                partial,
                            });
                        }
                        _ => bail!("the {table:?} table of an endpoint has rows of another one"),
                    }
                }
            }
            hosts.push(host);
        }
        Ok(Some(hosts))
    }

    /// Returns the page `request` selects of the software installed on the
    /// hosts of the device `device` names, as
    /// [`Store::dai_device_software`](crate::Store::dai_device_software)
    /// describes.
    pub(crate) fn device_software(
        &self,
        customer: u32,
        device: Uuid,
        name_part: Option<&str>,
        request: &DaiPageRequest<DaiHostSoftware>,
    ) -> Result<Option<DaiHostPage<DaiHostSoftware>>> {
        check_limit(request.limit)?;
        let snapshot = self.db.snapshot();
        let Some((_, endpoints)) = self.endpoints_of_device(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let part = name_part.map(str::to_lowercase);
        let (mut tables, mut found) = (Vec::new(), Vec::new());
        for (source, rows) in
            self.tables_of(&snapshot, customer, &endpoints, DaiHostTable::Software)?
        {
            let DaiHostRows::Software(rows) = rows else {
                bail!("the software table of an endpoint has rows of another one");
            };
            found.extend(
                rows.into_iter()
                    .filter(|row| {
                        part.as_ref()
                            .is_none_or(|part| row.name.to_lowercase().contains(part.as_str()))
                    })
                    .map(|row| DaiHostSoftware {
                        endpoint: source.endpoint,
                        name: row.name,
                        version: row.version,
                        publisher: row.publisher,
                    }),
            );
            tables.push(source);
        }
        Ok(Some(DaiHostPage {
            tables,
            page: distinct_page(found, DaiHostSoftware::key, request),
        }))
    }

    /// Returns the page `request` selects of the ports the hosts of the device
    /// `device` names listen on, as
    /// [`Store::dai_device_ports`](crate::Store::dai_device_ports) describes.
    pub(crate) fn device_ports(
        &self,
        customer: u32,
        device: Uuid,
        request: &DaiPageRequest<DaiHostPort>,
    ) -> Result<Option<DaiHostPage<DaiHostPort>>> {
        check_limit(request.limit)?;
        let snapshot = self.db.snapshot();
        let Some((_, endpoints)) = self.endpoints_of_device(&snapshot, customer, device)? else {
            return Ok(None);
        };
        let (mut tables, mut found) = (Vec::new(), Vec::new());
        for (source, rows) in
            self.tables_of(&snapshot, customer, &endpoints, DaiHostTable::ListeningPort)?
        {
            let DaiHostRows::ListeningPort(rows) = rows else {
                bail!("the port table of an endpoint has rows of another one");
            };
            found.extend(rows.into_iter().map(|row| DaiHostPort {
                endpoint: source.endpoint,
                protocol: row.protocol,
                address: row.address,
                port: row.port,
                process_name: row.process_name,
            }));
            tables.push(source);
        }
        Ok(Some(DaiHostPage {
            tables,
            page: distinct_page(found, DaiHostPort::key, request),
        }))
    }

    /// Returns the versions the software tables of `endpoints` that are usable
    /// at `now` give each of `names`, which are in lowercase, compared ignoring
    /// case, as `reader` sees them.
    pub(super) fn host_versions(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer: u32,
        endpoints: &[Uuid],
        names: &BTreeSet<String>,
        now: i64,
    ) -> Result<HashMap<String, BTreeSet<String>>> {
        let mut versions: HashMap<String, BTreeSet<String>> = HashMap::new();
        if names.is_empty() {
            return Ok(versions);
        }
        for &endpoint in endpoints {
            let id = DaiHostTableId {
                endpoint,
                table: DaiHostTable::Software,
            };
            if !self.is_table_usable(reader, customer, id, now)? {
                continue;
            }
            let DaiHostRows::Software(rows) = self.host_table_rows(reader, customer, id)? else {
                bail!("the software table of an endpoint has rows of another one");
            };
            for row in rows {
                let name = row.name.to_lowercase();
                if let Some(version) = row.version
                    && names.contains(&name)
                {
                    versions.entry(name).or_default().insert(version);
                }
            }
        }
        Ok(versions)
    }
}
