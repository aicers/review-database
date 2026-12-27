//! The retention of the DAI device tables, and their part of a customer's
//! deletion.
//!
//! As for the observation tables, each step scans a table outside any
//! transaction and changes what it found in transactions of at most
//! [`ROWS_PER_TRANSACTION`](super::ROWS_PER_TRANSACTION) rows, each row read
//! for update and checked again before it is changed. A step that changes
//! a binding or evidence row first reads the address's `dai ip state` row
//! for update and writes it back, as every writer of those rows does. The
//! rows a device's classification rests on are deleted device by device
//! instead, each deletion with the computation that does without the row, and
//! so is the time a device was last seen as a DHCP server cleared.
//!
//! A customer's deletion deletes its bindings with their reverse index
//! rows, its evidence, that of its endpoints included, and its IP states
//! address by address: each of its
//! transactions reads the address's IP state for update before it reads
//! the address's bindings and evidence, and writes the IP state, deleting
//! it in the transaction that leaves the address no row. The other device
//! tables it deletes by customer prefix.

use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    net::IpAddr,
};

use anyhow::{Context, Result};
use uuid::Uuid;

use super::{
    Dai, ROWS_PER_TRANSACTION, Txn,
    classify::{Classifier, InputOwner, InputTable},
    conflict::ConflictRow,
    cursor::DAY,
    customer_key,
    device::{
        Activity, AliasRow, BindingRow, ChangeEntry, ChangeSource, DeviceEdits, DeviceRow,
        EvidenceRow, FixedIpEndRow, Identifier, IdentifierRow, IpStateLock, NameSource, OrderKey,
        address_key, binding_key, decode_address_key, decode_binding_key,
        decode_device_binding_key, decode_device_key, decode_evidence_key, decode_identifier_key,
        device_binding_key, resolver_point_key,
    },
    host_evidence::decode_host_evidence_key,
    retention::HistoryStarts,
};

/// The time after which a device holding a MAC, an operator asset id, an
/// endpoint id or a hardware identifier of an endpoint that was not seen, or,
/// if it never was, created, becomes "not seen": 90 days.
pub(super) const NOT_SEEN_AGE: i64 = 90 * DAY;

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// transaction of the earlier-owner expiry, after it decided which
    /// owners to keep and before it commits.
    static OWNERS_CHECKED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next earlier-owner expiry transaction in this thread
/// runs before it commits.
#[cfg(test)]
pub(super) fn set_owners_checked_hook(hook: super::TestHook) {
    OWNERS_CHECKED.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// transaction of the input expiry, after it deleted its rows and
    /// computed the devices and before it commits.
    static INPUTS_DELETED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next input expiry transaction in this thread runs
/// before it commits.
#[cfg(test)]
pub(super) fn set_inputs_deleted_hook(hook: super::TestHook) {
    INPUTS_DELETED.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// transaction of the DHCP server expiry, after it computed the device
    /// and before it commits.
    static DHCP_SERVER_CLEARED: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next DHCP server expiry transaction in this thread runs
/// before it commits.
#[cfg(test)]
pub(super) fn set_dhcp_server_cleared_hook(hook: super::TestHook) {
    DHCP_SERVER_CLEARED.with(|cell| *cell.borrow_mut() = Some(hook));
}

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, in the next
    /// transaction of a customer deletion deleting an address's rows, after
    /// it read the address's bindings and evidence and before it deletes or
    /// writes any row.
    static ADDRESS_READ: std::cell::RefCell<Option<super::TestHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the next address deletion transaction of a customer
/// deletion in this thread runs after its reads.
#[cfg(test)]
pub(super) fn set_address_read_hook(hook: super::TestHook) {
    ADDRESS_READ.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// The IP state locks one retention transaction took, keyed by address.
#[derive(Default)]
pub(super) struct Locks(HashMap<(u32, String, IpAddr), IpStateLock>);

impl Locks {
    /// Reads the IP state of the address for update the first time.
    pub(super) fn lock(
        &mut self,
        dai: &Dai<'_>,
        txn: &Txn<'_>,
        customer: u32,
        site: &str,
        ip: IpAddr,
    ) -> Result<()> {
        if let Entry::Vacant(entry) = self.0.entry((customer, site.to_string(), ip)) {
            entry.insert(dai.lock_ip_state(txn, customer, site, ip)?);
        }
        Ok(())
    }

    /// Writes back every IP state locked.
    pub(super) fn write(self, dai: &Dai<'_>, txn: &Txn<'_>) -> Result<()> {
        for lock in self.0.values() {
            dai.write_ip_state(txn, lock)?;
        }
        Ok(())
    }
}

impl Dai<'_> {
    /// Applies the retention rules of the device tables at the time `now`,
    /// each customer's history from its start in `starts` on being kept.
    pub(super) fn apply_device_retention(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        self.retain_shared_candidates(now)?;
        self.retain_duplicate_candidates(now)?;
        self.expire_host_macs(starts)?;
        self.retain_pairs()?;
        self.apply_arp_retention(now)?;
        self.expire_ndp_exclusions(starts)?;
        self.estimate_binding_ends(now)?;
        self.expire_activity(now)?;
        self.apply_endpoint_retention(now, starts)?;
        self.apply_duid_retention(now, starts)?;
        self.expire_duid_sightings(now)?;
        self.delete_ended_bindings(starts)?;
        // After the bindings that ended before these, whose devices they concern, and
        // before the aliases, by which their devices are found.
        self.delete_expired(&self.fixed_ip_ends, starts, |value| {
            super::super::deserialize::<FixedIpEndRow>(value)
        })?;
        self.delete_old_evidence(starts)?;
        self.delete_old_host_evidence(starts)?;
        self.delete_expired(&self.aliases, starts, |value| {
            Ok(super::super::deserialize::<AliasRow>(value)?.time)
        })?;
        self.delete_expired(&self.changes, starts, |value| {
            Ok(ChangeEntry::decode(value)?.time)
        })?;
        self.delete_expired(&self.conflicts, starts, |value| {
            Ok(super::super::deserialize::<ConflictRow>(value)?.last)
        })?;
        self.expire_inputs(now, starts)?;
        self.expire_dhcp_servers(now, starts)?;
        self.delete_expired(&self.ip_state, starts, |value| {
            Ok(super::super::deserialize::<OrderKey>(value)?.time)
        })?;
        self.expire_earlier_owners(starts)?;
        self.expire_names(now, starts)?;
        self.expire_change_feed(starts)?;
        self.expire_port_alerts(starts)
    }

    /// Changes, in transactions of at most [`ROWS_PER_TRANSACTION`] rows,
    /// each binding `selected` selects, given its customer, as `change` says,
    /// after reading its address's IP state for update, and writes the IP
    /// state back.
    fn change_bindings(
        &self,
        selected: impl Fn(u32, &BindingRow) -> bool,
        change: impl Fn(&mut BindingRow) -> bool,
    ) -> Result<()> {
        let rows = self.scan_rows(&self.bindings, &[], |key, value| {
            let (customer, _, _, _) = decode_binding_key(key)?;
            Ok(selected(customer, &super::super::deserialize(value)?))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let mut locks = Locks::default();
                for (key, _) in chunk {
                    let (customer, site, ip, start) = decode_binding_key(key)?;
                    locks.lock(self, txn, customer, &site, ip)?;
                    let Some(mut row) = Self::get_row::<BindingRow>(txn, &self.bindings, key)?
                    else {
                        continue;
                    };
                    if !selected(customer, &row) {
                        continue;
                    }
                    if change(&mut row) {
                        Self::put_row(txn, &self.bindings, key, &row)?;
                    } else {
                        Self::delete_row(txn, &self.bindings, key)?;
                        Self::delete_row(
                            txn,
                            &self.device_bindings,
                            &device_binding_key(customer, row.device, &site, ip, start),
                        )?;
                    }
                }
                locks.write(self, txn)
            })?;
        }
        Ok(())
    }

    /// Writes the estimated end `last_strong + inactivity` of every binding
    /// with no end past that time at `now`.
    fn estimate_binding_ends(&self, now: i64) -> Result<()> {
        self.change_bindings(
            |_, row| row.end.is_none() && row.last_strong.saturating_add(row.inactivity) < now,
            |row| {
                row.end = Some(row.last_strong.saturating_add(row.inactivity));
                row.end_estimated = true;
                true
            },
        )
    }

    /// Deletes every binding that ended before its customer's history, with
    /// its reverse index row.
    fn delete_ended_bindings(&self, starts: &HistoryStarts) -> Result<()> {
        self.change_bindings(
            |customer, row| row.end.is_some_and(|end| end < starts.of(customer)),
            |_| false,
        )
    }

    /// Deletes every evidence row last seen before its customer's history,
    /// except binding evidence and "ARP exclusion end" rows at or after the
    /// start of a stored binding of its address that has no end or ended
    /// within that history, which a recomputation may still replay.
    fn delete_old_evidence(&self, starts: &HistoryStarts) -> Result<()> {
        let rows = self.scan_rows(&self.evidence, &[], |key, _| {
            let decoded = decode_evidence_key(key)?;
            Ok(decoded.last_seen < starts.of(decoded.customer))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                let mut locks = Locks::default();
                let mut kept_from: HashMap<(u32, String, IpAddr), Option<i64>> = HashMap::new();
                for (key, _) in chunk {
                    let decoded = decode_evidence_key(key)?;
                    let address = (decoded.customer, decoded.site.clone(), decoded.ip);
                    locks.lock(self, txn, decoded.customer, &decoded.site, decoded.ip)?;
                    if !kept_from.contains_key(&address) {
                        let live = self.replayed_from(
                            txn,
                            decoded.customer,
                            &decoded.site,
                            decoded.ip,
                            starts.of(decoded.customer),
                        )?;
                        kept_from.insert(address.clone(), live);
                    }
                    let Some(row) = Self::get_row::<EvidenceRow>(txn, &self.evidence, key)? else {
                        continue;
                    };
                    let keep_from = kept_from.get(&address).copied().flatten();
                    let order = row.order(&decoded.hash);
                    if row.is_replayed() && keep_from.is_some_and(|from| order.time >= from) {
                        continue;
                    }
                    Self::delete_row(txn, &self.evidence, key)?;
                }
                locks.write(self, txn)
            })?;
        }
        Ok(())
    }

    /// Returns the start of the earliest binding of (`customer`, `site`, `ip`)
    /// that has no end or ended at `long_ago`, the start of the customer's
    /// history, or later: a recomputation may still replay the evidence of the
    /// address from then on.
    ///
    /// The caller has read the address's IP state for update.
    pub(super) fn replayed_from(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        site: &str,
        ip: IpAddr,
        long_ago: i64,
    ) -> Result<Option<i64>> {
        Ok(self
            .bindings_in(txn, customer, site, ip)?
            .into_iter()
            .filter(|(_, row)| row.end.is_none_or(|end| end >= long_ago))
            .map(|(start, _)| start)
            .min())
    }

    /// Changes, in transactions of at most [`ROWS_PER_TRANSACTION`] rows,
    /// each device `selected` selects as `change` says, both given its
    /// customer, writing one change entry of source expiry at `now` per
    /// device it changes.
    fn change_devices(
        &self,
        now: i64,
        selected: impl Fn(u32, &DeviceRow) -> bool,
        change: impl Fn(u32, &mut super::device::DeviceEdit),
    ) -> Result<()> {
        let rows = self.scan_rows(&self.devices, &[], |key, value| {
            let (customer, _) = decode_device_key(key)?;
            Ok(selected(customer, &super::super::deserialize(value)?))
        })?;
        let mut by_customer: Vec<(u32, Vec<Uuid>)> = Vec::new();
        for (key, _) in &rows {
            let (customer, device) = decode_device_key(key)?;
            match by_customer.last_mut() {
                Some((last, devices)) if *last == customer => devices.push(device),
                _ => by_customer.push((customer, vec![device])),
            }
        }
        for (customer, devices) in by_customer {
            for chunk in devices.chunks(ROWS_PER_TRANSACTION) {
                self.write(|txn| {
                    for device in chunk {
                        let mut edits = DeviceEdits::default();
                        if let Some(edit) = edits.get(self, txn, customer, *device)?
                            && selected(customer, &edit.row)
                        {
                            change(customer, edit);
                        }
                        edits.flush(
                            self,
                            txn,
                            customer,
                            ChangeSource::Expiry,
                            now,
                            &Classifier::new(now),
                        )?;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    /// Deletes the DHCP fingerprints, observed attributes, services and
    /// software strings last seen before their customer's history, device by
    /// device, each transaction computing the device's classification without
    /// the rows it deletes, at `now`.
    ///
    /// The fingerprints of a MAC go with the device that holds it, or on
    /// their own if none does.
    fn expire_inputs(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        type Keys = Vec<(InputTable, Box<[u8]>)>;
        let mut expired: BTreeMap<(u32, InputOwner), Keys> = BTreeMap::new();
        for table in InputTable::ALL {
            let rows = self.scan_rows(table.map(self), &[], |key, value| {
                Ok(table.last_seen(value)? < starts.of_key(key)?)
            })?;
            for (key, _) in rows {
                let (customer, mut owner) = table.owner(&key)?;
                if let InputOwner::Mac(mac) = &owner {
                    let id = Identifier::mac(mac);
                    let held = self.read(|txn| self.identifier_in(txn, customer, &id))?;
                    if let Some(device) = held.and_then(|row| row.device) {
                        owner = InputOwner::Device(device);
                    }
                }
                expired
                    .entry((customer, owner))
                    .or_default()
                    .push((table, key));
            }
        }
        for ((customer, _), keys) in expired {
            let long_ago = starts.of(customer);
            for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
                self.write(|txn| self.delete_expired_inputs(txn, customer, chunk, now, long_ago))?;
            }
        }
        Ok(())
    }

    /// Deletes, within `txn`, the rows of `keys` still last seen before
    /// `long_ago`, and computes each device they are inputs of now.
    fn delete_expired_inputs(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        keys: &[(InputTable, Box<[u8]>)],
        now: i64,
        long_ago: i64,
    ) -> Result<()> {
        let mut edits = DeviceEdits::default();
        for (table, key) in keys {
            let map = table.map(self);
            let Some(value) = txn
                .get_for_update_cf(map.cf, key, crate::EXCLUSIVE)
                .context("cannot read DAI tables")?
            else {
                continue;
            };
            if table.last_seen(&value)? >= long_ago {
                continue;
            }
            Self::delete_row(txn, map, key)?;
            let device = match table.owner(key)?.1 {
                InputOwner::Device(device) => Some(device),
                // The MAC may have moved since the scan.
                InputOwner::Mac(mac) => self.fingerprint_holder(txn, customer, &mac)?,
            };
            if let Some(device) = device
                && let Some(edit) = edits.get(self, txn, customer, device)?
            {
                edit.mark_inputs_changed();
            }
        }
        edits.flush(
            self,
            txn,
            customer,
            ChangeSource::Expiry,
            now,
            &Classifier::new(now),
        )?;
        #[cfg(test)]
        if let Some(hook) = INPUTS_DELETED.with(|cell| cell.borrow_mut().take()) {
            hook(self.db);
        }
        Ok(())
    }

    /// Clears the time each device was last seen as a DHCP server if that is
    /// before its customer's history, each device in a transaction of its own
    /// that computes its classification without the flag and writes one change
    /// entry of source expiry, at `now`.
    fn expire_dhcp_servers(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let expired = |customer: u32, row: &DeviceRow| {
            row.dhcp_server_seen
                .is_some_and(|seen| seen < starts.of(customer))
        };
        let rows = self.scan_rows(&self.devices, &[], |key, value| {
            let (customer, _) = decode_device_key(key)?;
            Ok(expired(customer, &super::super::deserialize(value)?))
        })?;
        for (key, _) in &rows {
            let (customer, device) = decode_device_key(key)?;
            self.write(|txn| {
                let mut edits = DeviceEdits::default();
                if let Some(edit) = edits.get(self, txn, customer, device)?
                    && expired(customer, &edit.row)
                {
                    edit.clear_dhcp_server();
                }
                edits.flush(
                    self,
                    txn,
                    customer,
                    ChangeSource::Expiry,
                    now,
                    &Classifier::new(now),
                )?;
                #[cfg(test)]
                if let Some(hook) = DHCP_SERVER_CLEARED.with(|cell| cell.borrow_mut().take()) {
                    hook(self.db);
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Makes every active device holding a MAC, an operator asset id, an
    /// endpoint id or a hardware identifier of an endpoint last seen more than
    /// 90 days before `now` "not seen"; a device no observation has applied to
    /// yet counts from its creation.
    fn expire_activity(&self, now: i64) -> Result<()> {
        let oldest = now.saturating_sub(NOT_SEEN_AGE);
        self.change_devices(
            now,
            |_, row| {
                row.activity == Activity::Active
                    && row.last_seen.unwrap_or(row.created) < oldest
                    && row.has_strong_hardware_identifier()
            },
            |_, edit| edit.set_activity(Activity::NotSeen),
        )
    }

    /// Removes from every device the names of every source except operator
    /// last seen before its customer's history.
    fn expire_names(&self, now: i64, starts: &HistoryStarts) -> Result<()> {
        let expired = |customer: u32, source: NameSource, last_seen: i64| {
            source != NameSource::Operator && last_seen < starts.of(customer)
        };
        self.change_devices(
            now,
            |customer, row| {
                row.names
                    .iter()
                    .any(|name| expired(customer, name.source, name.last_seen))
            },
            |customer, edit| {
                edit.remove_names(|name| expired(customer, name.source, name.last_seen));
            },
        )
    }

    /// Removes from every identifier row the earlier owners the identifier
    /// left before its customer's history, except one whose device still has
    /// a stored binding with that identifier as its evidence identifier, or of an
    /// endpoint that is that identifier (see [`BindingRow::carrier`]).
    ///
    /// The bindings are read without tracking; what makes the decision safe
    /// is the identifier row, read for update and rewritten here, which
    /// every application or replay of evidence binding an earlier owner of the
    /// identifier writes too, unchanged if need be. So a binding of that
    /// owner added after the scan of [`binds_by`](Self::binds_by) makes this
    /// transaction conflict and the retry see it.
    fn expire_earlier_owners(&self, starts: &HistoryStarts) -> Result<()> {
        let has_old = |row: &IdentifierRow, long_ago: i64| {
            row.earlier_owners.iter().any(|o| o.left < long_ago)
        };
        let rows = self.scan_rows(&self.identifiers, &[], |key, value| {
            Ok(has_old(
                &super::super::deserialize(value)?,
                starts.of_key(key)?,
            ))
        })?;
        for chunk in rows.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for (key, _) in chunk {
                    let Some(mut row) =
                        Self::get_row::<IdentifierRow>(txn, &self.identifiers, key)?
                    else {
                        continue;
                    };
                    let (customer, id) = decode_identifier_key(key)?;
                    let long_ago = starts.of(customer);
                    if !has_old(&row, long_ago) {
                        continue;
                    }
                    let mut kept = Vec::with_capacity(row.earlier_owners.len());
                    for owner in &row.earlier_owners {
                        if owner.left >= long_ago
                            || self.binds_by(txn, customer, owner.device, &id)?
                        {
                            kept.push(*owner);
                        }
                    }
                    row.earlier_owners = kept;
                    Self::put_row(txn, &self.identifiers, key, &row)?;
                }
                #[cfg(test)]
                if let Some(hook) = OWNERS_CHECKED.with(|cell| cell.borrow_mut().take()) {
                    hook(self.db);
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Returns whether `device` has a stored binding whose evidence
    /// identifier is `id` or that goes with `id`, as `txn` sees them.
    fn binds_by(
        &self,
        txn: &Txn<'_>,
        customer: u32,
        device: Uuid,
        id: &Identifier,
    ) -> Result<bool> {
        let prefix = super::device::device_prefix(customer, device);
        for (key, _) in Self::scan(&self.device_bindings, txn, &prefix)? {
            let (_, _, site, ip, start) = decode_device_binding_key(&key)?;
            let binding = txn
                .get_cf(self.bindings.cf, binding_key(customer, &site, ip, start))
                .map_err(anyhow::Error::from)?
                .map(|value| super::super::deserialize::<BindingRow>(&value))
                .transpose()?;
            if binding.is_some_and(|binding| {
                binding.evidence_identifier == *id || binding.carrier() == *id
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- Customer deletion ----

    /// Deletes the resolver point of `sensor`.
    pub(super) fn delete_resolver_point(&self, sensor: &str) -> Result<()> {
        self.write(|txn| Self::delete_row(txn, &self.resolver_points, &resolver_point_key(sensor)))
    }

    /// Deletes the customer's rows of every customer-keyed device table.
    ///
    /// The bindings with their reverse index rows, the evidence and the IP
    /// states are deleted address by address, as
    /// [`delete_customer_addresses`](Self::delete_customer_addresses) does;
    /// the other tables by prefix.
    pub(super) fn delete_customer_device_rows(&self, customer_id: u32) -> Result<()> {
        let prefix = customer_key(customer_id);
        for map in [&self.devices, &self.identifiers, &self.aliases] {
            self.delete_prefix(map, &prefix)?;
        }
        self.delete_customer_addresses(customer_id)?;
        for map in [
            &self.fixed_ips,
            &self.fixed_ip_ends,
            &self.conflicts,
            &self.services,
            &self.software,
            &self.software_products,
            &self.unknown_fingerprints,
            &self.unknown_fingerprint_devices,
            &self.fingerprint_labels,
            &self.fingerprints,
            &self.attributes,
            &self.classifications,
            &self.changes,
            &self.change_feed,
            &self.change_feed_heads,
            &self.arp_macs,
            &self.arp_ips,
            &self.arp_creations,
            &self.ndp_macs,
            &self.ndp_exclusions,
        ] {
            self.delete_prefix(map, &prefix)?;
        }
        Ok(())
    }

    /// Deletes the customer's rows of the device tables that were written
    /// after [`delete_customer_device_rows`](Self::delete_customer_device_rows)
    /// deleted them, and the site policy guard, which a merge or a split can
    /// write again.
    ///
    /// The customer's settings are gone by now, so the processing of its
    /// endpoints creates no device any more, but an operator can split or
    /// merge those it created before that. A split adds a device after the
    /// keys to delete were listed, so the devices are deleted until none is
    /// found. From then on no split or merge commits: each reads the row of a
    /// device for update, so one under way conflicts with its deletion, and
    /// its retry finds no device. Only then are the rows of the other tables
    /// deleted, those outside this function included, as a split or a merge
    /// can add one or move one to a key not listed.
    pub(super) fn delete_remaining_device_rows(&self, customer_id: u32) -> Result<()> {
        let prefix = customer_key(customer_id);
        while !self.scan_keys(&self.devices, &prefix)?.is_empty() {
            self.delete_prefix(&self.devices, &prefix)?;
        }
        self.delete_customer_device_rows(customer_id)?;
        self.delete_prefix(&self.guard, &prefix)
    }

    /// Deletes the customer's bindings with their reverse index rows, its
    /// evidence, its host evidence and its IP states, one address at a time.
    ///
    /// The addresses are those the keys of the five tables under the
    /// customer hold, scanned outside any transaction, in key order. Each
    /// address's rows are deleted by
    /// [`delete_address_rows`](Self::delete_address_rows), in transactions
    /// that read the address's IP state for update and write it.
    fn delete_customer_addresses(&self, customer_id: u32) -> Result<()> {
        /// The address key of each address, with its site, its IP and the
        /// reverse index keys found under it.
        type Addresses = BTreeMap<Vec<u8>, (String, IpAddr, Vec<Box<[u8]>>)>;
        /// Returns the reverse index keys of the address, adding it first.
        fn add(
            addresses: &mut Addresses,
            customer: u32,
            site: String,
            ip: IpAddr,
        ) -> &mut Vec<Box<[u8]>> {
            &mut addresses
                .entry(address_key(customer, &site, ip))
                .or_insert_with(|| (site, ip, Vec::new()))
                .2
        }
        let prefix = customer_key(customer_id);
        let mut addresses: Addresses = BTreeMap::new();
        for key in self.scan_keys(&self.bindings, &prefix)? {
            let (_, site, ip, _) = decode_binding_key(&key)?;
            add(&mut addresses, customer_id, site, ip);
        }
        for key in self.scan_keys(&self.device_bindings, &prefix)? {
            let (_, _, site, ip, _) = decode_device_binding_key(&key)?;
            add(&mut addresses, customer_id, site, ip).push(key);
        }
        for key in self.scan_keys(&self.evidence, &prefix)? {
            let decoded = decode_evidence_key(&key)?;
            add(&mut addresses, customer_id, decoded.site, decoded.ip);
        }
        for key in self.scan_keys(&self.host_evidence, &prefix)? {
            let (_, site, ip, _) = decode_host_evidence_key(&key)?;
            add(&mut addresses, customer_id, site, ip);
        }
        for key in self.scan_keys(&self.ip_state, &prefix)? {
            let (_, site, ip) = decode_address_key(&key)?;
            add(&mut addresses, customer_id, site, ip);
        }
        for (site, ip, reverse) in addresses.into_values() {
            self.delete_address_rows(customer_id, &site, ip, reverse)?;
        }
        Ok(())
    }

    /// Deletes the bindings of (`customer`, `site`, `ip`) with their reverse
    /// index rows, its evidence and host evidence, the reverse index rows of `reverse`, found
    /// under the address, that no binding backs, and its IP state.
    ///
    /// Each transaction reads the address's IP state for update before it
    /// reads the address's bindings and evidence, deletes at most
    /// [`ROWS_PER_TRANSACTION`] of those rows, and writes the IP state back:
    /// unchanged while rows are left, and deleting its key in the
    /// transaction that leaves none. So a writer of the address racing a
    /// transaction makes it conflict, and its retry sees what the writer
    /// added.
    fn delete_address_rows(
        &self,
        customer: u32,
        site: &str,
        ip: IpAddr,
        mut reverse: Vec<Box<[u8]>>,
    ) -> Result<()> {
        let prefix = address_key(customer, site, ip);
        loop {
            let (done, handled) = self.write(|txn| {
                let mut lock = self.lock_ip_state(txn, customer, site, ip)?;
                let stored = self.bindings_in(txn, customer, site, ip)?;
                let mut evidence = Vec::new();
                for map in [&self.evidence, &self.host_evidence] {
                    let rows = Self::scan(map, txn, &prefix)?;
                    evidence.extend(rows.into_iter().map(|(key, _)| (map, key)));
                }
                #[cfg(test)]
                if let Some(hook) = ADDRESS_READ.with(|cell| cell.borrow_mut().take()) {
                    hook(self.db);
                }
                let mut budget = ROWS_PER_TRANSACTION;
                let kept: BTreeMap<i64, BindingRow> = stored
                    .iter()
                    .skip(budget)
                    .map(|(start, row)| (*start, row.clone()))
                    .collect();
                budget -= stored.len() - kept.len();
                self.write_bindings(txn, customer, site, ip, &stored, &kept)?;
                let mut evidence_left = evidence.len();
                for (map, key) in evidence.iter().take(budget) {
                    Self::delete_row(txn, map, key)?;
                    evidence_left -= 1;
                    budget -= 1;
                }
                // The leading reverse index keys handled: those a binding
                // backs, which go with it, and those deleted here.
                let mut handled = 0;
                for key in &reverse {
                    let (_, device, _, _, start) = decode_device_binding_key(key)?;
                    if stored.get(&start).is_none_or(|row| row.device != device) {
                        if budget == 0 {
                            break;
                        }
                        Self::delete_row(txn, &self.device_bindings, key)?;
                        budget -= 1;
                    }
                    handled += 1;
                }
                let done = kept.is_empty() && evidence_left == 0 && handled == reverse.len();
                if done {
                    lock.current = None;
                }
                self.write_ip_state(txn, &lock)?;
                Ok((done, handled))
            })?;
            if done {
                return Ok(());
            }
            reverse.drain(..handled);
        }
    }
}
