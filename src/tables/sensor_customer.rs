//! The `sensor_customers` table.
//!
//! The history of a sensor name is one row, keyed by the name. Two writes that
//! touch the history of one name therefore always conflict, and the retried
//! one decides again on what the other has stored.

use std::{
    collections::{BTreeMap, BTreeSet},
    iter,
    ops::Range,
};

use anyhow::{Context, Result};
use rocksdb::{
    DBAccess, Direction, IteratorMode, OptimisticTransactionDB, SnapshotWithThreadMode, Transaction,
};
use serde::{Deserialize, Serialize};

use super::{CustomerDataDeletionJob, NodeTable};
use crate::{EXCLUSIVE, Iterable, Map, Table};

/// The time of an entry that holds from the beginning of time.
const BEGINNING: i64 = i64::MIN;

type Txn<'d> = Transaction<'d, OptimisticTransactionDB>;

/// An entry of the history of a sensor name. It holds from its time until the
/// next entry of the name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Entry {
    /// In nanoseconds since 1970 (UTC).
    time: i64,
    /// The customer the name belongs to, or `None` for closed time.
    customer_id: Option<u32>,
}

/// The parts of a time range in which a sensor name belonged to a customer.
///
/// All times are in nanoseconds since 1970 (UTC).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SensorCustomerParts {
    /// The parts, in order of time, each with its start included and its end
    /// excluded. None is empty, and no two of them touch.
    pub parts: Vec<Range<i64>>,
    /// Since when the name is registered: the time of its first entry. Time
    /// before it is unregistered: it belongs to nobody because this server did
    /// not know the sensor yet. Time from it on that is not in `parts` is
    /// closed or that of another customer.
    ///
    /// `None` if the first entry holds from the beginning of time, and if the
    /// name has no entry.
    pub registered_since: Option<i64>,
}

/// A part of a time range in which a sensor name had one owner, as
/// [`SensorCustomerTable::owners`] returns it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SensorOwnerPart {
    /// The times of the part, with its start included and its end excluded, in
    /// nanoseconds since 1970 (UTC). It is not empty.
    pub times: Range<i64>,
    /// The customer the name belonged to, or `None` if it belonged to nobody:
    /// the time was closed, or before the name was registered.
    pub customer_id: Option<u32>,
}

/// A sensor that a customer has or had, and when, as
/// [`Store::sensors_of_customer`](crate::Store::sensors_of_customer) returns
/// it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustomerSensor {
    /// The sensor name, as [`sensor_name`](crate::sensor_name) makes it.
    pub sensor: String,
    /// Whether a node gives the name to the customer now, by its applied
    /// profile, and the name is not marked.
    pub current: bool,
    /// Since when the name is registered, in nanoseconds since 1970 (UTC): the
    /// time of its first entry, whoever had it then. `None` if that entry holds
    /// from the beginning of time, and if the name has no entry.
    ///
    /// It tells the two kinds of time outside `parts` apart, so that a caller
    /// can say why it shows no records there. Before it, this server did not
    /// know the sensor yet, and the time belongs to nobody. From it on, the
    /// time is closed or that of another customer. It does not extend `parts`.
    pub registered: Option<i64>,
    /// The ranges in which the sensor belonged to the customer, in order of
    /// time. None is empty, and no two of them touch.
    ///
    /// There is none if a node gives the name to the customer, but the history
    /// does not, as after
    /// [`forget_customer`](SensorCustomerTable::forget_customer).
    pub parts: Vec<CustomerSensorPart>,
}

/// A range of time in which a sensor belonged to a customer.
///
/// The times are in nanoseconds since 1970 (UTC).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CustomerSensorPart {
    /// The start, included, or `None` for the beginning of time.
    pub start: Option<i64>,
    /// The end, excluded, or `None` if the range goes on.
    pub end: Option<i64>,
}

impl CustomerSensorPart {
    /// Returns whether `time` is in the range.
    pub(super) fn contains(&self, time: i64) -> bool {
        self.start.is_none_or(|start| start <= time) && self.end.is_none_or(|end| time < end)
    }
}

/// A sensor that a customer had when the deletion of the customer's data began,
/// or before, and when, as [`CustomerDataDeletionJob::sensor_periods`] keeps it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CustomerSensorPeriods {
    /// The sensor name, as [`sensor_name`](crate::sensor_name) makes it.
    pub sensor: String,
    /// The periods in which the sensor belonged to the customer, at least one,
    /// in order of time. None is empty, and no two of them touch.
    ///
    /// Unlike in [`CustomerSensor::parts`], the first one has no start if the
    /// customer had the sensor first: what the sensor saw before it was
    /// registered is then deleted with the rest. The last one has no end if the
    /// sensor was not given to another customer, also if no node gives the name
    /// any more.
    pub periods: Vec<CustomerSensorPart>,
}

/// The refusal of a write of a node that would change which sensors a customer
/// has while the customer's data is being deleted.
///
/// [`NodeTable::put`], [`NodeTable::update`] and
/// [`NodeTable::update_with_engine_documents`] return it inside their error,
/// where [`anyhow::Error::downcast_ref`] finds it. Nothing was written.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "sensor {sensor} cannot be given to customer {customer_id} or taken from it while the \
     customer's data is being deleted"
)]
pub struct CustomerDeletionInProgress {
    /// The customer with an unfinished deletion job.
    pub customer_id: u32,
    /// The sensor name the write would give to the customer or take from it.
    pub sensor: String,
}

/// The history of a sensor name, as
/// [`histories`](SensorCustomerTable::histories) reads it. It has at least one
/// entry, in order of time.
pub(super) struct SensorHistory(Vec<Entry>);

impl SensorHistory {
    /// Returns the customer of the latest entry, or `None` if that has none.
    pub(super) fn latest_customer(&self) -> Option<u32> {
        self.0.last().and_then(|entry| entry.customer_id)
    }

    /// Returns whether an entry is that of `customer_id`.
    pub(super) fn names(&self, customer_id: u32) -> bool {
        self.0
            .iter()
            .any(|entry| entry.customer_id == Some(customer_id))
    }

    /// Returns the periods in which the name was not that of `customer_id`, in
    /// order of time, each with its start included and its end excluded. None is
    /// empty, and no two of them touch.
    ///
    /// Unlike in [`SensorCustomerTable::parts`], the time before the first entry
    /// counts as that of the customer of this entry, and is closed for everyone
    /// if it has none.
    pub(super) fn closed_periods(&self, customer_id: u32) -> Vec<Range<i64>> {
        let changes = || self.0.iter().skip(1).map(|entry| entry.time);
        let starts = iter::once(i64::MIN).chain(changes());
        let ends = changes().chain(iter::once(i64::MAX));
        let mut periods: Vec<Range<i64>> = Vec::new();
        for (entry, (start, end)) in self.0.iter().zip(starts.zip(ends)) {
            if entry.customer_id == Some(customer_id) || start >= end {
                continue;
            }
            match periods.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => periods.push(start..end),
            }
        }
        periods
    }
}

/// Whose a sensor name is by the latest entry of its history, and since when.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LatestCustomer {
    /// The customer, or `None` if the time is closed.
    pub(super) customer_id: Option<u32>,
    /// Since when the name is that customer's, or closed, without a break, in
    /// nanoseconds since 1970 (UTC). It is the beginning of time, `i64::MIN`, if
    /// it was never anything else: the time before the name was registered
    /// counts for the customer that had it first.
    pub(super) since: i64,
}

/// A sensor name that a customer lost by a write of a node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct LostSensor {
    pub(super) name: String,
    /// The customer that had it.
    pub(super) customer_id: u32,
    /// Since when it had it, as [`LatestCustomer::since`].
    pub(super) since: i64,
    /// The time of the entry that ends its time, or that such an entry would have
    /// if the name got none.
    pub(super) time: i64,
}

/// What a write of a node changed about whose the sensor names are.
#[derive(Debug, Default)]
pub(super) struct SensorChanges {
    /// The time of the new entry if the write *moved* the name the node has
    /// after it to another customer: if the name got a new entry after an
    /// earlier one, which is then of another customer or of none.
    pub(super) moved: Option<i64>,
    /// The names that customers lost: the name that moved, or that a node without
    /// a sensor agent took over so that it is closed, and the old name if the
    /// write closed it.
    pub(super) lost: Vec<LostSensor>,
}

/// What the applied profile and the agents of a node say about a sensor name,
/// before or after a write of the node.
pub(super) struct SensorHost {
    /// The sensor name of the hostname, whether or not the node gives it.
    pub(super) name: String,
    /// The customer of the applied profile.
    pub(super) customer_id: u32,
    /// Whether the node has a sensor agent, and so gives the name.
    pub(super) has_sensor: bool,
}

/// The `sensor_customers` table, holding which customer each sensor name
/// belonged to at which time.
///
/// # Purpose
///
/// A sensor can store the packets it receives, and keeps them on its disk when
/// its node moves to another customer. This history tells to which customer the
/// sensor belonged at the time of a packet, so that a caller can keep the
/// packets of one customer from another. In the same way it tells whose the
/// traffic records of a sensor are, which stay in the Data Store after a move,
/// and the site map of a customer lists by it the times whose records are not to
/// be counted for the customer. It limits nothing by itself.
///
/// **For packets, the caller checks whose the sensor is now.** No method checks
/// who asks or whether the sensor still belongs to the customer: one that no
/// longer has the sensor is still given the parts of the time in which it had
/// it. Its records of that time stay open to it, but the packets do not.
///
/// [`owners`](Self::owners) tells who had a name over a time range, for a caller
/// that acts for no customer. The one-hour rows of the metrics of a sensor are
/// computed by it; see [`MetricsTable`](crate::MetricsTable).
///
/// [`parts`](Self::parts) answers for one name, and
/// [`Store::sensors_of_customer`](crate::Store::sensors_of_customer) for every
/// name a customer has or had.
///
/// Device identification starts the state of a sensor anew when a name with an
/// entry gets one for another customer; see `sensor_move` in `dai`. Its reads go
/// by the latest entry of each name: the state of a sensor counts only for the
/// customer that has it, and for the time since it has it.
///
/// [`Store::dai_site_map`](crate::Store::dai_site_map) uses the history twice. It
/// goes by the latest entry of a name that no node gives, to list the sensor for
/// no other customer than the one that had it last. And it fills
/// [`SiteMap::closed_periods`](review_protocol::types::SiteMap::closed_periods),
/// the times in which a sensor was not that of the customer, from all entries of
/// a name. There, the time before the name was registered is that of its first
/// customer, while for packets this time belongs to nobody.
///
/// # History
///
/// The history goes by sensor name, as [`sensor_name`](crate::sensor_name)
/// makes it, and not by node: a node can be removed and added again for another
/// customer while the disk of the sensor stays. A name belongs to the customer
/// of the *applied* profile of the node that gives it; a draft profile does
/// not count.
///
/// An entry has a time and a customer, and holds until the next entry of the
/// same name. Time can belong to nobody in two ways:
///
/// * **Unregistered** is the time before the first entry of the name. This
///   server did not know the sensor yet. Only the site map and the periods of a
///   deletion job give this time to the customer of the first entry.
/// * **Closed** is the time of an entry without a customer. It was that of a
///   customer who must not be named any more, it is not clear whose it was, or
///   the name was given up in a write that also changed the customer, by rule 4.
///
/// # Rules
///
/// [`NodeTable::put`], [`NodeTable::update`],
/// [`NodeTable::update_with_engine_documents`] and [`NodeTable::remove`] keep
/// the history up to date, in the transaction of the write and with these
/// rules, in this order. A direct write of an agent, through
/// [`Store::agents_map`](crate::Store::agents_map), does not.
///
/// 1. If the node gets another hostname, whether or not it has a sensor agent,
///    the name of the new hostname takes over the history of the old one,
///    because the disk is the same. The entries of the old name stay, and only
///    rule 4 adds one to them.
///    * If the new name has no entries, it takes over those of the old name,
///      and so its unregistered time.
///    * If the new name has entries, a time before the write belongs to a
///      customer under it only if its own entries give it to that customer, and
///      the history of the old name gives it to the same customer or does not
///      reach back to it: the time is before the first entry of the old name,
///      or the old name has no entry. Other time from the first entry of the
///      new name on is closed. So a customer that replaces the box of a sensor,
///      and adds the new box under a temporary hostname first, keeps its time.
///    * The time before the first entry of the new name stays unregistered,
///      unless the history of the old name gives a part of it to a customer
///      other than the one of that entry, or closes it. Such a part is closed,
///      and the history then starts with it, so any time between it and that
///      entry is closed too.
/// 2. If the name has no entry, it gets one. If a node gave the name before the
///    write, so that the node was stored before this table existed, the entry
///    holds from the beginning of time, for the customer the name had then, and
///    the next rules follow. Otherwise the name is new here, and the entry holds
///    from the time of the write, for the customer the name has after it.
/// 3. If the customer the name has after the write is not the one of its latest
///    entry, also if that has none, the name gets a new entry with the time of
///    the write, or one nanosecond after the latest entry if that has the same
///    time or a later one.
/// 4. If one write gives the node another hostname and another customer, both by
///    the applied profile, the old name is closed: it gets an entry without a
///    customer, with the time that rule 3 would give it. The sensor can go on
///    sending under its old name until it uses the new one. What it sends then
///    is not the earlier customer's any more. It is not given to the later one
///    either: if the node was reused for another machine, the old sensor may
///    still see the traffic of the earlier customer.
///    * This holds whether or not the node has a sensor agent. If the node gave
///      the old name and that had no entry, it first gets the one from the
///      beginning of time, as rule 2 says.
///    * The old name is not closed if its latest entry is not that of the
///      customer the node had before the write, or if it has no entry.
///    * It is not closed either if another node, of any customer, gives it after
///      the write. An agent that cannot be decoded gives no name here.
///    * The new name takes over the history of the old one as it was before the
///      write, without this entry.
/// 5. In every other case nothing changes. In particular, the entries stay when
///    a node is removed, when only its hostname changes, and when the same
///    customer gets the name back while its entry is the latest, so a customer
///    that adds its node again under the same name keeps its time. A name that
///    rule 4 closed stays closed until a node gives it again, and then rule 3
///    adds an entry, also for the earlier customer.
///
/// So a customer that gets a sensor back also gets the time in which it had the
/// sensor before, but not the time in between.
///
/// A name without an entry, as one stored before this table existed, belongs to
/// the customer whose node gives it now, for all time, and to nobody if no node
/// gives it or nodes of different customers give it.
///
/// # Marked sensors
///
/// A restore confirmation mark closes the history from the supplied move time,
/// or the earlier of the backup and restore times. Later entries are discarded.
/// Saved DAI gaps and departures of later entries end at this boundary too.
/// Time before the boundary keeps its ownership, including when a name has no
/// history: it belongs to the single customer whose nodes give it, or to nobody
/// if nodes of different customers give it.
/// Replacing a mark never reopens closed time. Answers alone change no history.
/// Marks survive changes of settings, sensor agents, and `forget_customer`.
/// A rename carries the mark and its closed boundary to the new name, leaving
/// the old name closed. Corrections also close the node's former names, only
/// until it left each name, so later nodes that reuse them keep their time.
/// A different applied customer ends the mark and starts ownership at its
/// supplied move time, or the write time. If the current name had its own
/// history before the rename, ownership starts no earlier than that rename.
/// A later rename to a name without history removes this restriction.
/// Clearing the applied hostname or removing the applied profile and returning
/// to the same name is not a rename, unless another node gave that name to a
/// customer in between. Such a return keeps the move time and any earlier
/// rename restriction. While the name is absent it stays closed from the
/// boundary until another node gives it to a customer. If that happens, the
/// return is a rename to a name with history: it closes all time from the
/// boundary again, and ownership cannot start before the return. Otherwise the
/// name stays closed until ownership starts at the move time or the write that
/// gives the node to another customer. Device identification starts anew at
/// that same time, also when one write returns the name and changes customer.
/// Removal ends the mark without opening closed time. Marking preserves the
/// earlier customer's DAI gaps once, even during deletion; ending a mark checks
/// the new customer's deletion job.
/// Current node-based lookups exclude marked names.
///
/// # Deletion of a customer's data
///
/// The job of a deletion, [`CustomerDataDeletionJob`], holds the sensors of its
/// customer with their periods. A write of a marked node is refused with
/// [`CustomerDeletionInProgress`] only if it gives the node to another customer
/// and that customer has an unfinished deletion job. The refusals below do not
/// apply to a marked node.
///
/// For an unmarked node, so that the job's periods stay right, a write is
/// refused while the job of a customer is unfinished, if it
///
/// * gives a sensor name to the customer. That includes a name whose latest
///   entry is the customer's already, if the node did not give it before, and a
///   new name that takes over time of the customer by rule 1, also if the node
///   is that of another customer by now;
/// * ends the last period of the customer under a name, by rule 1, 3 or 4. That
///   includes a name the job says the customer still has, after
///   [`forget_customer`](Self::forget_customer) closed its time in the history.
///
/// Every other write is accepted, such as a move of a sensor from one of the
/// other customers to another under the same name. So is every removal of a
/// node, since the deletion itself removes those of the customer.
///
/// A write that does either reads the job of the customer in its own transaction,
/// and conflicts with a concurrent creation of the job: either the job knows the
/// write, or the write is refused.
///
/// # Limits
///
/// * If the hostname of a node is changed first and its customer in a later
///   write, the old name stays with the earlier customer, although the sensor
///   may still use it: the second write does not know the old name. The same
///   holds if the node is removed and the host is added under another name for
///   another customer, and if the write that changes the customer leaves the
///   node without a hostname.
/// * If the customer is changed first and the hostname later, the old name
///   belongs to the later customer from the first write on, which is right. So
///   this is the order to recommend. It needs a sensor agent on the node at the
///   first write. Without one, rule 3 adds no entry, and the old name stays with
///   the earlier customer.
/// * Time before the node of a sensor was added here belongs to nobody. What
///   follows for the packets of that time is for the caller to decide. This
///   concerns a sensor that ran before it was registered, a node that was
///   removed and added under another hostname, also for the same customer, a
///   new installation of this server without a restored backup, and a node that
///   was added after the backup that was restored. The site map gives this time
///   to the first customer instead.
/// * If this server is installed anew without its backup after a sensor moved,
///   the history starts with the later customer. That customer then counts as the
///   first, and the site map does not close the earlier customer's time for it.
///   So a new installation has to restore the backup.
/// * What a sensor stored before it was registered here is not known to this
///   history. If a box that holds packets of somebody else from that time is
///   renamed to a name with earlier entries, those packets count as that name's:
///   the customer the name belonged to at their time is given that time, and
///   so can be shown them.
/// * Packets from a replayed capture count by the times they were captured, not
///   by when they were replayed, so a capture from before the registration falls
///   into unregistered time.
/// * After a backup was restored, the history is that of the backup. A move made
///   after the backup is unknown until the node is saved for the other customer
///   again, and then counts from that save on.
/// * The time of a move is that of the clock of this server, and the time of a
///   packet that of the sensor. A difference between the clocks moves the border
///   by as much.
#[derive(Clone)]
pub struct SensorCustomerTable<'d> {
    map: Map<'d>,
}

impl<'d> SensorCustomerTable<'d> {
    /// Opens the `sensor_customers` table in the database.
    ///
    /// Returns `None` if it does not exist.
    pub(super) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            map: Map::open(db, super::SENSOR_CUSTOMERS)?,
        })
    }

    /// Returns the parts of `range`, its start included and its end excluded,
    /// in which the sensor name `sensor` belonged to the customer
    /// `customer_id`, and since when the name is registered.
    ///
    /// The times are in nanoseconds since 1970 (UTC). A range that is empty, or
    /// ends before it starts, has no parts.
    ///
    /// Whether the sensor belongs to the customer now is left to the caller:
    /// see [`SensorCustomerTable`]. The result never tells whose the time
    /// outside the parts was.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored record cannot
    /// be decoded.
    pub fn parts(
        &self,
        customer_id: u32,
        sensor: &str,
        range: Range<i64>,
    ) -> Result<SensorCustomerParts> {
        let history = self.history_of(sensor)?;
        let parts = parts_of(&history, customer_id)
            .into_iter()
            .filter_map(|part| {
                let start = part
                    .start
                    .map_or(range.start, |start| start.max(range.start));
                let end = part.end.map_or(range.end, |end| end.min(range.end));
                (start < end).then_some(start..end)
            })
            .collect();
        Ok(SensorCustomerParts {
            parts,
            registered_since: registered_since(&history),
        })
    }

    /// Returns who owned the sensor name `sensor` in `range`, its start included
    /// and its end excluded: the parts of the range in order of time, each with
    /// its customer or none.
    ///
    /// The times are in nanoseconds since 1970 (UTC). The parts cover the whole
    /// range, and two that touch have different owners. A range that is empty, or
    /// ends before it starts, has no parts.
    ///
    /// The time before the name was registered has no customer, and neither has
    /// closed time; the two are not told apart, so where they touch they are one
    /// part. A name without an entry is judged as in [`parts`](Self::parts): it
    /// belongs, for all time, to the customer whose node gives it, and to nobody
    /// if no node gives it or nodes of two customers do. For every customer, the
    /// parts with its ID are those that [`parts`](Self::parts) returns.
    ///
    /// The answer names every customer that had the sensor. A caller that answers
    /// a customer uses [`parts`](Self::parts), which names no other.
    ///
    /// # Errors
    ///
    /// Returns an error if the database query fails or a stored record cannot be
    /// decoded.
    pub fn owners(&self, sensor: &str, range: Range<i64>) -> Result<Vec<SensorOwnerPart>> {
        let history = self.history_of(sensor)?;
        // The unregistered time comes first; it is empty if the first entry holds
        // from the beginning of time.
        let starts = iter::once((BEGINNING, None))
            .chain(history.iter().map(|entry| (entry.time, entry.customer_id)));
        let ends = history
            .iter()
            .map(|entry| entry.time)
            .chain(iter::once(i64::MAX));
        let mut parts: Vec<SensorOwnerPart> = Vec::new();
        for ((start, customer_id), end) in starts.zip(ends) {
            let times = start.max(range.start)..end.min(range.end);
            if times.is_empty() {
                continue;
            }
            match parts.last_mut() {
                Some(last) if last.customer_id == customer_id => last.times.end = times.end,
                _ => parts.push(SensorOwnerPart { times, customer_id }),
            }
        }
        Ok(parts)
    }

    /// Returns the history of the sensor name `sensor`. That of a name without an
    /// entry is one entry from the beginning of time for the customer whose nodes
    /// give it, or empty if no node or nodes of two customers do.
    fn history_of(&self, sensor: &str) -> Result<Vec<Entry>> {
        // The history and the nodes are read as of one moment.
        let snapshot = self.map.db.snapshot();
        let mut history = snapshot
            .get_cf(self.map.cf, sensor)
            .with_context(|| format!("failed to read the customers of sensor {sensor}"))?
            .map_or_else(|| Ok(Vec::new()), |row| decode(sensor.as_bytes(), &row))?;
        if history.is_empty() {
            let customers: BTreeSet<u32> = self
                .nodes()?
                .sensor_names_in_snapshot(&snapshot)?
                .into_iter()
                .filter(|(_, name)| name == sensor)
                .map(|(customer_id, _)| customer_id)
                .collect();
            // With nodes of two customers it is not clear whose the name is.
            if customers.len() == 1 {
                history.extend(customers.into_iter().map(from_beginning));
            }
        }
        Ok(history)
    }

    /// Returns every sensor the customer `customer_id` has or had, sorted by
    /// name, as [`Store::sensors_of_customer`](crate::Store::sensors_of_customer)
    /// describes.
    pub(crate) fn sensors_of_customer(&self, customer_id: u32) -> Result<Vec<CustomerSensor>> {
        self.sensors_of_customer_with(customer_id, || ())
    }

    /// Returns the sensors of a customer as [`Self::sensors_of_customer`] does,
    /// calling `before_scan` before the scan of the nodes and before that of the
    /// histories.
    fn sensors_of_customer_with(
        &self,
        customer_id: u32,
        before_scan: impl Fn(),
    ) -> Result<Vec<CustomerSensor>> {
        // The history and the nodes are read as of one moment.
        let snapshot = self.map.db.snapshot();
        before_scan();
        let given = self.nodes()?.sensor_names_in_snapshot(&snapshot)?;
        before_scan();
        let mut sensors = sensors_from(
            customer_id,
            snapshot.iterator_cf(self.map.cf, IteratorMode::Start),
            &given,
        )?;
        for mark in super::sensor_confirmation::marks_in(self.map.db, &snapshot)?.into_values() {
            if !mark.active {
                continue;
            }
            let name = mark.sensor;
            if mark.customer_id != customer_id || sensors.iter().any(|sensor| sensor.sensor == name)
            {
                continue;
            }
            let history: Vec<Entry> = snapshot
                .get_cf(self.map.cf, &name)
                .with_context(|| format!("cannot read history of marked sensor {name}"))?
                .map_or_else(|| Ok(Vec::new()), |row| decode(name.as_bytes(), &row))?;
            sensors.push(CustomerSensor {
                sensor: name,
                current: false,
                registered: registered_since(&history),
                parts: Vec::new(),
            });
        }
        sensors.sort_unstable_by(|a, b| a.sensor.cmp(&b.sensor));
        Ok(sensors)
    }

    /// Returns every sensor the customer `customer_id` has or had, sorted by
    /// name, with the periods the deletion job of the customer keeps. Those are
    /// the parts [`Self::sensors_of_customer`] returns, but with the time before
    /// the registration for the customer that had the sensor first.
    pub(crate) fn periods_of_customer(
        &self,
        customer_id: u32,
    ) -> Result<Vec<CustomerSensorPeriods>> {
        Ok(self
            .sensors_of_customer(customer_id)?
            .into_iter()
            .filter_map(|sensor| {
                let mut periods = sensor.parts;
                let first = periods.first_mut()?;
                if first.start == sensor.registered {
                    first.start = None;
                }
                Some(CustomerSensorPeriods {
                    sensor: sensor.sensor,
                    periods,
                })
            })
            .collect())
    }

    /// Returns the history of each sensor name that has an entry, as `snapshot`
    /// holds them.
    pub(super) fn histories(
        &self,
        snapshot: &SnapshotWithThreadMode<'_, impl DBAccess>,
    ) -> Result<BTreeMap<String, SensorHistory>> {
        let mut histories = BTreeMap::new();
        for item in snapshot.iterator_cf(self.map.cf, IteratorMode::Start) {
            let (key, row) = item.context("failed to read the customers of the sensors")?;
            let history = decode(&key, &row)?;
            if !history.is_empty() {
                histories.insert(name_of(&key)?.to_string(), SensorHistory(history));
            }
        }
        Ok(histories)
    }

    /// Returns whose each sensor name with a history is by its latest entry, as
    /// `snapshot` holds the table, reading it once.
    pub(super) fn latest_in_snapshot(
        &self,
        snapshot: &SnapshotWithThreadMode<'_, impl DBAccess>,
    ) -> Result<BTreeMap<String, LatestCustomer>> {
        Ok(self
            .histories(snapshot)?
            .into_iter()
            .filter_map(|(name, history)| Some((name, latest_of(&history.0)?)))
            .collect())
    }

    /// Forgets the customer `customer_id`, for the deletion of its data.
    ///
    /// Every entry of the customer stays, but without the customer, so its time
    /// is closed to the customers that come after. A name without an entry that
    /// a node of the customer gives gets a closed entry from the beginning of
    /// time, since all its time was that of the customer.
    ///
    /// It succeeds when there are none, so an interrupted deletion can run
    /// again. If a node of the customer still gives a name, the next write of
    /// that node gives the customer an entry again.
    ///
    /// # Errors
    ///
    /// Returns an error if the database operation fails or a stored record
    /// cannot be decoded.
    pub fn forget_customer(&self, customer_id: u32) -> Result<()> {
        self.forget_customer_with(customer_id, || (), || Ok(()))
    }

    /// Forgets a customer as [`Self::forget_customer`] does, calling
    /// `between_scans` after each scan of the histories and before that of the
    /// nodes, and `before_commit` before each commit.
    fn forget_customer_with(
        &self,
        customer_id: u32,
        between_scans: impl Fn(),
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<()> {
        // A concurrent change of a hostname can copy an entry of the customer to
        // a row the scan does not see. It either read the row it copies before
        // the commit below, and then conflicts with it, or committed before, and
        // then the next scan sees the copy.
        while crate::util::retry_on_contention(|| {
            self.forget_found(customer_id, &between_scans, &before_commit)
        })? {}
        Ok(())
    }

    /// Takes the customer out of every history that names it, in one
    /// transaction. Returns whether there was any.
    fn forget_found(
        &self,
        customer_id: u32,
        between_scans: impl Fn(),
        before_commit: impl Fn() -> Result<()>,
    ) -> Result<bool> {
        // The histories and the nodes are read as of one moment. Otherwise a
        // node without an entry could leave the customer between the two scans:
        // the first would miss the entry that write stores, and the second the
        // node. A write after that moment is seen below, where the rows are read
        // for update.
        let snapshot = self.map.db.snapshot();
        let mut names: Vec<Box<[u8]>> = Vec::new();
        for item in snapshot.iterator_cf(self.map.cf, IteratorMode::Start) {
            let (name, row) = item.context("failed to read the customers of the sensors")?;
            if decode(&name, &row)?
                .iter()
                .any(|entry| entry.customer_id == Some(customer_id))
            {
                names.push(name);
            }
        }
        between_scans();
        for (customer, name) in self.nodes()?.sensor_names_in_snapshot(&snapshot)? {
            if customer == customer_id
                && snapshot
                    .get_cf(self.map.cf, &name)
                    .with_context(|| format!("failed to read the customers of sensor {name}"))?
                    .is_none()
            {
                names.push(name.into_bytes().into());
            }
        }
        if names.is_empty() {
            return Ok(false);
        }
        let txn = self.map.db.transaction();
        for name in names {
            let mut history = self.read_for_update(&txn, &name)?;
            if history.is_empty() {
                history.push(from_beginning(customer_id));
            }
            for entry in &mut history {
                if entry.customer_id == Some(customer_id) {
                    entry.customer_id = None;
                }
            }
            self.write(&txn, &name, &history)?;
        }
        before_commit()?;
        txn.commit()
            .with_context(|| format!("failed to forget customer {customer_id} of the sensors"))?;
        Ok(true)
    }

    /// Records, within `txn`, a write of a node that had the applied hostname
    /// and customer `before` and has `after`, by the rules of
    /// [`SensorCustomerTable`]. Either is `None` if the node does not exist then
    /// or has no applied hostname.
    ///
    /// Returns whether the write moves the name of `after`, and which names
    /// customers lose by it.
    ///
    /// Fails with [`CustomerDeletionInProgress`] as described in the deletion
    /// rules of [`SensorCustomerTable`], including the exception for marked nodes.
    ///
    /// `now` is called at most once, after everything the decision depends on
    /// was read for update, so that an attempt that commits never stores a time
    /// from before a write it had to wait for.
    #[allow(clippy::too_many_lines)] // Every rule, in the order they apply.
    pub(super) fn record(
        &self,
        txn: &Txn<'_>,
        node_id: u32,
        before: Option<&SensorHost>,
        after: Option<&SensorHost>,
        removed: bool,
        now: impl Fn() -> Result<i64>,
    ) -> Result<SensorChanges> {
        if let Some(changes) = self.record_marked(txn, node_id, after, removed, &now)? {
            return Ok(changes);
        }
        let mut changes = SensorChanges::default();
        let renamed = before
            .zip(after)
            .is_some_and(|(before, after)| before.name != after.name);
        // The customers whose periods the write changes in a way their deletion
        // job would have to know, each with a name it changes them under.
        let mut concerned: BTreeMap<u32, &str> = BTreeMap::new();

        // The history of the name the node had, with the entry it is owed if
        // the node was stored before this table existed.
        let mut old = Vec::new();
        if let Some(before) = before
            && (renamed || before.has_sensor)
        {
            old = self.read_for_update(txn, before.name.as_bytes())?;
            if old.is_empty() && before.has_sensor {
                old.push(from_beginning(before.customer_id));
                self.write(txn, before.name.as_bytes(), &old)?;
                if renamed {
                    // If a node of another customer gives the name too, it was
                    // nobody's until this entry.
                    concerned.insert(before.customer_id, &before.name);
                }
            }
        }

        let Some(after) = after.filter(|after| renamed || after.has_sensor) else {
            return Ok(changes);
        };
        let stored = self.read_for_update(txn, after.name.as_bytes())?;
        let mut history = if !renamed {
            stored.clone()
        } else if stored.is_empty() {
            old.clone()
        } else {
            take_over(&old, &stored)
        };
        let registers = after.has_sensor
            && history.last().and_then(|entry| entry.customer_id) != Some(after.customer_id);
        // The name to close, by rule 4 of `SensorCustomerTable`.
        let closes = match before {
            Some(before)
                if renamed
                    && before.customer_id != after.customer_id
                    && old.last().and_then(|entry| entry.customer_id)
                        == Some(before.customer_id)
                    && !self
                        .nodes()?
                        .gives_sensor_name_in_transaction(txn, &before.name)? =>
            {
                Some(before)
            }
            _ => None,
        };
        let given_before = !renamed
            && before
                .is_some_and(|before| before.has_sensor && before.customer_id == after.customer_id);
        if registers || (after.has_sensor && !given_before) {
            concerned.insert(after.customer_id, &after.name);
        }
        if stored.is_empty() {
            for customer_id in history.iter().filter_map(|entry| entry.customer_id) {
                concerned.insert(customer_id, &after.name);
            }
        }
        if let Some(customer_id) = stored.last().and_then(|entry| entry.customer_id)
            && (registers
                || parts_of(&stored, customer_id).last() != parts_of(&history, customer_id).last())
        {
            concerned.insert(customer_id, &after.name);
        }
        if let Some(before) = closes {
            concerned.insert(before.customer_id, &before.name);
        }
        for (customer_id, sensor) in concerned {
            self.check_deletion_job(txn, customer_id, sensor)?;
        }
        if registers {
            self.check_forgotten(&after.name, &stored)?;
        }

        // Without a sensor agent the name gets no entry, but rule 1 can close it for
        // the customer of its latest one.
        let is_taken = !registers
            && latest_of(&stored).is_some_and(|latest| {
                latest.customer_id.is_some()
                    && history.last().and_then(|entry| entry.customer_id) != latest.customer_id
            })
            && !self
                .nodes()?
                .gives_sensor_name_in_transaction(txn, &after.name)?;
        if registers || is_taken || closes.is_some() {
            let now = now()?;
            if registers || is_taken {
                // `take_over` can drop the latest entry of either history.
                let latest = stored
                    .last()
                    .into_iter()
                    .chain(old.last().filter(|_| renamed))
                    .max_by_key(|entry| entry.time);
                let time = time_after(latest, now)?;
                // The customer whose node gave the name until now had it, also if
                // its entry was closed by a deletion of its data.
                let giver = before
                    .filter(|before| !renamed && before.has_sensor)
                    .map(|before| before.customer_id);
                if let Some(latest) = latest_of(&stored)
                    && let Some(customer_id) = giver.or(latest.customer_id)
                {
                    changes.lost.push(LostSensor {
                        name: after.name.clone(),
                        customer_id,
                        since: latest.since,
                        time,
                    });
                }
                if registers {
                    changes.moved = (!history.is_empty()).then_some(time);
                    history.push(Entry {
                        time,
                        customer_id: Some(after.customer_id),
                    });
                }
            }
            if let Some(before) = closes {
                let time = time_after(old.last(), now)?;
                changes
                    .lost
                    .extend(latest_of(&old).map(|latest| LostSensor {
                        name: before.name.clone(),
                        customer_id: before.customer_id,
                        since: latest.since,
                        time,
                    }));
                old.push(Entry {
                    time,
                    customer_id: None,
                });
                self.write(txn, before.name.as_bytes(), &old)?;
            }
        }
        if history != stored {
            self.write(txn, after.name.as_bytes(), &history)?;
        }
        Ok(changes)
    }

    /// Closes ownership from the supplied move time, or the effective backup
    /// time, and preserves the earlier customer's DAI gaps in this transaction.
    // The release operation that will call this is deliberately outside this issue.
    #[allow(dead_code)]
    pub(crate) fn mark_sensor(
        &self,
        txn: &Txn<'_>,
        sensor: &str,
        move_time: Option<i64>,
    ) -> Result<()> {
        use super::sensor_confirmation::{self, Mark};
        let mut marks = sensor_confirmation::marks_for_update(self.map.db, txn)?;
        let nodes = self.nodes()?.sensor_nodes_in_transaction(txn, sensor)?;
        let (node_id, customer_id) = match nodes.first().copied() {
            Some(owner) => owner,
            None => sensor_confirmation::marked_owner(&marks, sensor)?
                .with_context(|| format!("no node gives sensor {sensor}"))?,
        };
        let previous = marks.remove(&node_id);
        let active = previous.as_ref().is_none_or(|mark| mark.active);
        let since_before = previous.as_ref().map(|mark| mark.since);
        let renamed_at = previous.as_ref().and_then(|mark| mark.renamed_at);
        let already_marked = previous.is_some();
        let mut aliases = previous.map_or_else(BTreeMap::new, |mark| mark.aliases);
        let time = match move_time {
            Some(time) => time,
            None => sensor_confirmation::backup_time(self.map.db, txn)?,
        };
        let mut history = self.read_for_update(txn, sensor.as_bytes())?;
        if history.is_empty() {
            anyhow::ensure!(!already_marked, "marked sensor {sensor} has no history");
            // Match the legacy ownership lookup: different customers sharing
            // a name gave it to nobody, even before the mark's boundary.
            let unambiguous = nodes.iter().all(|(_, customer)| *customer == customer_id);
            history.push(Entry {
                time: BEGINNING,
                customer_id: unambiguous.then_some(customer_id),
            });
        }
        let alias = aliases.entry(sensor.to_string()).or_default();
        if active {
            alias.until = None;
        }
        alias
            .customers
            .extend(history.iter().filter_map(|entry| entry.customer_id));
        alias.customers.insert(customer_id);
        let dai = super::Dai::open(self.map.db).context("the DAI tables must exist")?;
        if !already_marked && let Some(latest) = latest_of(&history) {
            dai.keep_gaps_of_lost_sensor(
                txn,
                &LostSensor {
                    name: sensor.to_string(),
                    customer_id,
                    since: latest.since,
                    time,
                },
            )?;
        }
        self.revise_mark_aliases(txn, &dai, &mut aliases, sensor, history, time)?;
        marks.insert(
            node_id,
            Mark {
                sensor: sensor.to_string(),
                active,
                customer_id,
                since: since_before.map_or(time, |since| since.min(time)),
                move_time,
                renamed_at,
                aliases,
            },
        );
        sensor_confirmation::put_marks(self.map.db, txn, &marks)
    }

    /// Revises all the names the mark has used within this transaction.
    fn revise_mark_aliases(
        &self,
        txn: &Txn<'_>,
        dai: &super::Dai<'_>,
        aliases: &mut BTreeMap<String, super::sensor_confirmation::MarkedAlias>,
        sensor: &str,
        mut history: Vec<Entry>,
        time: i64,
    ) -> Result<()> {
        for (name, alias) in aliases {
            let mut stored = if name == sensor {
                std::mem::take(&mut history)
            } else {
                self.read_for_update(txn, name.as_bytes())?
            };
            alias
                .customers
                .extend(stored.iter().filter_map(|entry| entry.customer_id));
            let closed = time..alias.until.unwrap_or(i64::MAX);
            for customer in &alias.customers {
                dai.close_sensor_loss_times(txn, *customer, name, &closed)?;
            }
            close_times(&mut stored, time, alias.until);
            self.write(txn, name.as_bytes(), &stored)?;
        }
        Ok(())
    }

    /// Closes the name a marked node leaves, retaining the boundary so that a
    /// later correction cannot take a later node's ownership away.
    fn leave_marked_name(
        &self,
        txn: &Txn<'_>,
        mark: &mut super::sensor_confirmation::Mark,
        time: i64,
    ) -> Result<Vec<Entry>> {
        let mut history = self.read_for_update(txn, mark.sensor.as_bytes())?;
        if mark.active {
            let until = time.max(mark.since);
            let alias = mark
                .aliases
                .get_mut(&mark.sensor)
                .context("marked node has no current alias")?;
            alias.until = Some(until);
            close_times(&mut history, mark.since, Some(until));
            self.write(txn, mark.sensor.as_bytes(), &history)?;
        }
        Ok(history)
    }

    /// Takes a new name for the same marked node without reopening its history.
    fn rename_marked(
        &self,
        txn: &Txn<'_>,
        mark: &mut super::sensor_confirmation::Mark,
        name: &str,
        time: i64,
        reused: bool,
    ) -> Result<Vec<Entry>> {
        let old = self.leave_marked_name(txn, mark, time)?;
        let stored = self.read_for_update(txn, name.as_bytes())?;
        // The history check also handles marks stored before reuse was tracked.
        // New writes retain reuse separately because later history revisions
        // can erase the intervening owner's entries.
        let returning = !reused
            && mark.sensor == name
            && mark.aliases.get(name).is_some_and(|alias| {
                stored.last().is_some_and(|entry| {
                    entry.customer_id.is_none()
                        && alias.until.is_some_and(|until| entry.time <= until)
                })
            });
        if !returning {
            mark.renamed_at = (!stored.is_empty()).then_some(time);
        }
        let customers: BTreeSet<_> = mark
            .aliases
            .values()
            .flat_map(|alias| alias.customers.iter().copied())
            .chain(
                old.iter()
                    .chain(&stored)
                    .filter_map(|entry| entry.customer_id),
            )
            .chain(iter::once(mark.customer_id))
            .collect();
        let alias = mark.aliases.entry(name.to_string()).or_default();
        alias.until = None;
        alias.customers.extend(customers);
        let dai = super::Dai::open(self.map.db).context("the DAI tables must exist")?;
        for customer in &alias.customers {
            dai.close_sensor_loss_times(txn, *customer, name, &(mark.since..i64::MAX))?;
        }
        let mut history = if stored.is_empty() {
            old
        } else {
            take_over(&old, &stored)
        };
        close_from(&mut history, mark.since);
        mark.sensor = name.to_string();
        mark.active = true;
        Ok(history)
    }

    /// Handles the marked node before the ordinary ownership rules can give it
    /// back to its earlier customer.
    fn record_marked(
        &self,
        txn: &Txn<'_>,
        node_id: u32,
        after: Option<&SensorHost>,
        removed: bool,
        now: impl Fn() -> Result<i64>,
    ) -> Result<Option<SensorChanges>> {
        use super::sensor_confirmation;
        let mut marks = sensor_confirmation::marks_for_update(self.map.db, txn)?;
        if marks.is_empty() {
            return Ok(None);
        }
        let mut reused = sensor_confirmation::reused_names_for_update(self.map.db, txn)?;
        let Some(mut mark) = marks.remove(&node_id) else {
            if self.record_marked_name_reuse(txn, &marks, &mut reused, after)? {
                sensor_confirmation::put_reused_names(self.map.db, txn, &reused)?;
            }
            return Ok(None);
        };
        let mut reuse_changed = false;
        let mut changes = SensorChanges::default();
        if let Some(after) = after {
            let name_reused = reused.remove(&node_id);
            reuse_changed |= name_reused;
            let mut history = if !mark.active || mark.sensor != after.name {
                self.rename_marked(txn, &mut mark, &after.name, now()?, name_reused)?
            } else {
                self.read_for_update(txn, after.name.as_bytes())?
            };
            if after.customer_id == mark.customer_id {
                marks.insert(node_id, mark);
            } else {
                self.check_deletion_job(txn, after.customer_id, &after.name)?;
                let time = mark.move_time.map_or_else(&now, Ok)?;
                let time = mark.renamed_at.map_or(time, |renamed| time.max(renamed));
                history.retain(|entry| entry.time < time);
                if let Some(renamed_at) = mark.renamed_at {
                    for entry in &mut history {
                        if entry.time < renamed_at && entry.customer_id == Some(after.customer_id) {
                            entry.customer_id = None;
                        }
                    }
                }
                history.push(Entry {
                    time,
                    customer_id: Some(after.customer_id),
                });
                changes.moved = Some(time);
                reuse_changed |=
                    self.record_marked_name_reuse(txn, &marks, &mut reused, Some(after))?;
            }
            self.write(txn, after.name.as_bytes(), &history)?;
        } else if !removed {
            self.leave_marked_name(txn, &mut mark, now()?)?;
            mark.active = false;
            let customer = self
                .nodes()?
                .applied_profile_in_transaction(node_id, txn)?
                .map(|profile| profile.customer_id);
            if let Some(customer) = customer.filter(|customer| *customer != mark.customer_id) {
                self.check_deletion_job(txn, customer, &mark.sensor)?;
                reuse_changed |= reused.remove(&node_id);
            } else {
                marks.insert(node_id, mark);
            }
        } else {
            reuse_changed |= reused.remove(&node_id);
        }
        if reuse_changed {
            sensor_confirmation::put_reused_names(self.map.db, txn, &reused)?;
        }
        sensor_confirmation::put_marks(self.map.db, txn, &marks)?;
        Ok(Some(changes))
    }

    /// Remembers another node giving an absent marked name before later writes
    /// can erase that ownership from the history.
    fn record_marked_name_reuse(
        &self,
        txn: &Txn<'_>,
        marks: &super::sensor_confirmation::Marks,
        reused: &mut BTreeSet<u32>,
        after: Option<&SensorHost>,
    ) -> Result<bool> {
        let Some(after) = after else {
            return Ok(false);
        };
        let mut changed = false;
        for (id, mark) in marks {
            if mark.active || mark.sensor != after.name || reused.contains(id) {
                continue;
            }
            let until = mark
                .aliases
                .get(&mark.sensor)
                .and_then(|alias| alias.until)
                .context("inactive marked node has no departure time")?;
            // Preserve evidence in older stores too, including when this write
            // only revises the history and gives no sensor name itself.
            let history = self.read_for_update(txn, after.name.as_bytes())?;
            if after.has_sensor
                || history
                    .last()
                    .is_some_and(|entry| entry.customer_id.is_some() || entry.time > until)
            {
                changed |= reused.insert(*id);
            }
        }
        Ok(changed)
    }

    /// Refuses, within `txn`, a write that gives `sensor` to `customer_id` or
    /// takes it from the customer if the customer has an unfinished deletion
    /// job. Otherwise `txn` conflicts with a concurrent creation of that job.
    fn check_deletion_job(&self, txn: &Txn<'_>, customer_id: u32, sensor: &str) -> Result<()> {
        if self
            .deletion_jobs()?
            .is_unfinished_against_creation(txn, customer_id)?
        {
            return Err(CustomerDeletionInProgress {
                customer_id,
                sensor: sensor.to_string(),
            }
            .into());
        }
        Ok(())
    }

    /// Refuses a write that gives `sensor`, with the history `stored`, to a
    /// customer if its latest entry is closed and an unfinished deletion job says
    /// that its customer still has the sensor. The history does not name that
    /// customer any more once [`Self::forget_customer`] took it out.
    ///
    /// The caller has read `stored` for update. The job is older than the closed
    /// entry, so it is among the stored ones.
    fn check_forgotten(&self, sensor: &str, stored: &[Entry]) -> Result<()> {
        if stored
            .last()
            .is_none_or(|entry| entry.customer_id.is_some())
        {
            return Ok(());
        }
        for job in self.deletion_jobs()?.iter(Direction::Forward, None) {
            let job = job?;
            let has_sensor = job.sensor_periods.iter().any(|of| {
                of.sensor == sensor && of.periods.last().is_some_and(|last| last.end.is_none())
            });
            if has_sensor && job.is_unfinished() {
                return Err(CustomerDeletionInProgress {
                    customer_id: job.customer_id,
                    sensor: sensor.to_string(),
                }
                .into());
            }
        }
        Ok(())
    }

    fn deletion_jobs(&self) -> Result<Table<'d, CustomerDataDeletionJob>> {
        Table::<CustomerDataDeletionJob>::open(self.map.db)
            .context("the customer deletion job table does not exist")
    }

    /// Returns the entries of `name`, in order of time, read for update within
    /// `txn`; none if the name has no row.
    fn read_for_update(&self, txn: &Txn<'_>, name: &[u8]) -> Result<Vec<Entry>> {
        txn.get_for_update_cf(self.map.cf, name, EXCLUSIVE)
            .with_context(|| {
                format!(
                    "failed to read the customers of sensor {}",
                    name.escape_ascii()
                )
            })?
            .map_or_else(|| Ok(Vec::new()), |row| decode(name, &row))
    }

    fn write(&self, txn: &Txn<'_>, name: &[u8], history: &[Entry]) -> Result<()> {
        self.map
            .put_with_transaction(name, &super::serialize(&history)?, txn)
            .with_context(|| {
                format!(
                    "failed to write the customers of sensor {}",
                    name.escape_ascii()
                )
            })
    }

    fn nodes(&self) -> Result<NodeTable<'d>> {
        NodeTable::open(self.map.db).context("the node tables do not exist")
    }
}

/// Closes every later entry without changing time before the boundary.
fn close_from(history: &mut Vec<Entry>, time: i64) {
    history.retain(|entry| entry.time < time);
    history.push(Entry {
        time,
        customer_id: None,
    });
}

/// Closes a former name only until the node left it. Later entries can belong
/// to another node that reused the hostname.
fn close_times(history: &mut Vec<Entry>, from: i64, until: Option<i64>) {
    let Some(until) = until else {
        close_from(history, from);
        return;
    };
    if from >= until {
        return;
    }
    let owner = entry_at(history, until).and_then(|entry| entry.customer_id);
    let tail: Vec<_> = history
        .iter()
        .copied()
        .filter(|entry| entry.time > until)
        .collect();
    history.retain(|entry| entry.time < from);
    history.push(Entry {
        time: from,
        customer_id: None,
    });
    history.push(Entry {
        time: until,
        customer_id: owner,
    });
    history.extend(tail);
}

/// Returns the entry of a name that belongs to `customer_id` from the beginning
/// of time.
fn from_beginning(customer_id: u32) -> Entry {
    Entry {
        time: BEGINNING,
        customer_id: Some(customer_id),
    }
}

/// Returns the time of a new entry written at `now` after the entry `latest`:
/// `now`, or one nanosecond after `latest` if that has the same time or a later
/// one.
fn time_after(latest: Option<&Entry>, now: i64) -> Result<i64> {
    match latest {
        Some(Entry { time, .. }) if *time >= now => time
            .checked_add(1)
            .with_context(|| format!("no time is left after {time}")),
        _ => Ok(now),
    }
}

/// Returns whose the name of `history` is by its latest entry, or `None` if it
/// has none.
fn latest_of(history: &[Entry]) -> Option<LatestCustomer> {
    let customer_id = history.last()?.customer_id;
    let since = history
        .iter()
        .rev()
        .take_while(|entry| entry.customer_id == customer_id)
        .last()?
        .time;
    let is_first = history.first().is_some_and(|first| first.time == since);
    Some(LatestCustomer {
        customer_id,
        since: if is_first { BEGINNING } else { since },
    })
}

/// Returns the ranges in which `history` gives its name to `customer_id`, in
/// order of time and joined where they touch. The last one has no end if the
/// latest entry is the customer's.
fn parts_of(history: &[Entry], customer_id: u32) -> Vec<CustomerSensorPart> {
    let mut parts: Vec<CustomerSensorPart> = Vec::new();
    let ends = history
        .iter()
        .skip(1)
        .map(|next| Some(next.time))
        .chain(iter::once(None));
    for (entry, end) in history.iter().zip(ends) {
        if entry.customer_id != Some(customer_id) {
            continue;
        }
        match parts.last_mut() {
            Some(last) if last.end == Some(entry.time) => last.end = end,
            _ => parts.push(CustomerSensorPart {
                start: Some(entry.time).filter(|time| *time != BEGINNING),
                end,
            }),
        }
    }
    parts
}

/// Returns the time of the first entry of `history`, or `None` if it holds from
/// the beginning of time or there is none.
fn registered_since(history: &[Entry]) -> Option<i64> {
    history
        .first()
        .map(|entry| entry.time)
        .filter(|time| *time != BEGINNING)
}

/// Returns every sensor `customer_id` has or had, sorted by name, by the rows
/// `histories` of the `sensor_customers` table and `given`, the sensor names the
/// nodes give, each with the customer of the node.
///
/// Both have to be read as of one moment, from one snapshot or in one
/// transaction.
fn sensors_from(
    customer_id: u32,
    histories: impl Iterator<Item = Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
    given: &BTreeSet<(u32, String)>,
) -> Result<Vec<CustomerSensor>> {
    // The names the nodes of the customer give, each with whether a node of
    // another customer gives it too.
    let mut own: BTreeMap<&str, bool> = given
        .iter()
        .filter(|(customer, _)| *customer == customer_id)
        .map(|(_, name)| (name.as_str(), false))
        .collect();
    for (customer, name) in given {
        if *customer != customer_id
            && let Some(shared) = own.get_mut(name.as_str())
        {
            *shared = true;
        }
    }

    let mut sensors = Vec::new();
    for item in histories {
        let (key, row) = item.context("failed to read the customers of the sensors")?;
        let history = decode(&key, &row)?;
        if history.is_empty() {
            continue;
        }
        let name = name_of(&key)?;
        let current = own.remove(name).is_some();
        let parts = parts_of(&history, customer_id);
        if current || !parts.is_empty() {
            sensors.push(CustomerSensor {
                sensor: name.to_string(),
                current,
                registered: registered_since(&history),
                parts,
            });
        }
    }
    // What is left has no entry. With nodes of two customers it is not clear
    // whose the name is.
    sensors.extend(
        own.into_iter()
            .filter(|(_, shared)| !shared)
            .map(|(name, _)| CustomerSensor {
                sensor: name.to_string(),
                current: true,
                registered: None,
                parts: parts_of(&[from_beginning(customer_id)], customer_id),
            }),
    );
    sensors.sort_unstable_by(|a, b| a.sensor.cmp(&b.sensor));
    Ok(sensors)
}

/// Returns the history of a name with the entries `new`, at least one, after it
/// took over the history `old` of another name, by rule 1 of
/// [`SensorCustomerTable`].
fn take_over(old: &[Entry], new: &[Entry]) -> Vec<Entry> {
    let first_customer = new.first().and_then(|entry| entry.customer_id);
    let mut times: Vec<i64> = old.iter().chain(new).map(|entry| entry.time).collect();
    times.sort_unstable();
    times.dedup();
    let mut history: Vec<Entry> = Vec::new();
    for time in times {
        let before = entry_at(old, time);
        let customer_id = if let Some(own) = entry_at(new, time) {
            // Time the old name does not reach back to is that of the new one.
            own.customer_id
                .filter(|customer| before.is_none_or(|old| old.customer_id == Some(*customer)))
        } else if history.is_empty()
            && first_customer.is_some()
            && before.and_then(|old| old.customer_id) == first_customer
        {
            // The time before the first entry of the new name stays
            // unregistered.
            continue;
        } else {
            None
        };
        if history
            .last()
            .is_none_or(|last| last.customer_id != customer_id)
        {
            history.push(Entry { time, customer_id });
        }
    }
    history
}

/// Returns the entry of `history` that holds at `time`, or `None` if the time is
/// unregistered.
fn entry_at(history: &[Entry], time: i64) -> Option<&Entry> {
    history.iter().rev().find(|entry| entry.time <= time)
}

/// Returns the sensor name that `key`, the key of a row, is.
fn name_of(key: &[u8]) -> Result<&str> {
    std::str::from_utf8(key).with_context(|| format!("invalid sensor name {}", key.escape_ascii()))
}

/// Decodes the stored history of `name`.
fn decode(name: &[u8], row: &[u8]) -> Result<Vec<Entry>> {
    super::deserialize(row).with_context(|| {
        format!(
            "failed to decode the customers of sensor {}",
            name.escape_ascii()
        )
    })
}

#[cfg(test)]
mod tests;
