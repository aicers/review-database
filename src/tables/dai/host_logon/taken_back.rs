//! What a session did that is none any longer, taken back.
//!
//! A start that arrives late can make the start of a counted session the second
//! one of another. Its logon is taken from `dai logons` at once, by the count
//! alone. What else it did is settled here, after every session of the
//! application is written, because only what is left tells it:
//!
//! - the **times of the logon row**, which are those of the sessions still
//!   counted in it. No other observation counts logons of these protocols;
//! - the **use of the device**. A row of `dai account devices` holds two times
//!   and not what gave them, so if it begins or ends at the start taken back, it
//!   is made again from the uses that are stored otherwise: other sessions, the
//!   authenticated logons sensors saw from the device, and the RADIUS sessions on
//!   it. Without any it is deleted, and the next use is a first one;
//! - the **change of a first use** in the change feed. It is deleted if the use is
//!   gone or if what is the first use now is in a learning period, and else gets
//!   the time of that.
//!
//! # Concurrency
//!
//! The scans here are not tracked. The accounts were read for update before, and
//! whatever adds a session, a logon or a row of a device used writes the row of
//! its account, so it conflicts or is seen.

use std::collections::{BTreeSet, HashMap};

use anyhow::Result;
use uuid::Uuid;

use super::{
    super::{
        Dai, DaiSettings, KeyWriter, Txn,
        account::{AccountRow, LogonKey, LogonProtocol, LogonRow, account_key, decode_logon_key},
        account_device::{AccountDeviceRow, account_device_key},
        change_feed::{FeedChange, FeedRow, is_learning, is_learning_since},
        cursor::{DAY, date_of},
        device::device_prefix,
        logon_session_read::device_of,
        radius::RadiusAccountRow,
    },
    session_logon_key,
};

/// The use of a device that a session recorded.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Use {
    account: Uuid,
    /// The device the session was counted on.
    device: Uuid,
    start: i64,
}

/// The logons and uses of sessions that are none any longer.
#[derive(Debug, Default)]
pub(super) struct TakenBack {
    logons: Vec<LogonKey>,
    uses: BTreeSet<Use>,
}

/// A change of a first use in the feed, with its current account and device.
struct FirstUse {
    number: u64,
    observed_at: i64,
    account: Uuid,
    device: Uuid,
}

impl TakenBack {
    /// Adds the session that started at `start`, of the logon row of `key` and
    /// counted on `device`.
    pub(super) fn add(&mut self, key: LogonKey, device: Uuid, start: i64) {
        self.uses.insert(Use {
            account: key.account,
            device,
            start,
        });
        if !self.logons.contains(&key) {
            self.logons.push(key);
        }
    }

    /// Settles, within `txn` at `now`, what the sessions did, once all sessions
    /// that are left are written.
    pub(super) fn settle(
        self,
        dai: &Dai<'_>,
        txn: &Txn<'_>,
        customer: u32,
        settings: &DaiSettings,
        now: i64,
    ) -> Result<()> {
        if self.logons.is_empty() {
            return Ok(());
        }
        let mut settling = Settling {
            dai,
            txn,
            customer,
            settings,
            now,
            devices: HashMap::new(),
            first_uses: Vec::new(),
        };
        for key in &self.logons {
            settling.bound_logons(key)?;
        }
        let accounts: BTreeSet<Uuid> = self.uses.iter().map(|used| used.account).collect();
        settling.read_first_uses(&accounts)?;
        for used in self.uses {
            settling.take_back_use(used)?;
        }
        Ok(())
    }
}

/// The settling of what was taken back, with what it has read for that.
struct Settling<'a> {
    dai: &'a Dai<'a>,
    txn: &'a Txn<'a>,
    customer: u32,
    settings: &'a DaiSettings,
    now: i64,
    /// The current device of each device id found.
    devices: HashMap<Uuid, Uuid>,
    /// The changes of first uses by the accounts concerned.
    first_uses: Vec<FirstUse>,
}

impl Settling<'_> {
    /// Returns the current device of `device`, itself if it names none.
    fn current(&mut self, device: Uuid) -> Result<Uuid> {
        if let Some(current) = self.devices.get(&device) {
            return Ok(*current);
        }
        let found = self.dai.resolve_device(self.txn, self.customer, device)?;
        let current = found.unwrap_or(device);
        self.devices.insert(device, current);
        Ok(current)
    }

    /// Gives the logon row of `key`, if there still is one, the times of the
    /// sessions counted in it.
    fn bound_logons(&self, key: &LogonKey) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let Some(row) = dai.logon_row_in(txn, customer, key)? else {
            return Ok(());
        };
        let from = i64::from(key.date).saturating_mul(DAY);
        let mut times: Option<(i64, i64)> = None;
        for (start, session) in
            dai.sessions_of_account(txn, customer, key.account, (from, end_of_date(from)))?
        {
            if session_logon_key(&session, start)?.as_ref() == Some(key) {
                let (first, last) = times.unwrap_or((start, start));
                times = Some((first.min(start), last.max(start)));
            }
        }
        let Some((first_seen, last_seen)) = times else {
            return Ok(());
        };
        let bounded = LogonRow {
            first_seen,
            last_seen,
            ..row
        };
        dai.replace_logon_row(txn, customer, key, &bounded)
    }

    /// Reads the changes of the first uses by `accounts` from the feed.
    fn read_first_uses(&mut self, accounts: &BTreeSet<Uuid>) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let mut current: HashMap<Uuid, Uuid> = HashMap::new();
        for (number, row) in dai.first_uses_in(txn, customer)? {
            let FeedRow {
                observed_at,
                change:
                    FeedChange::AccountFirstDevice { account, device }
                    | FeedChange::PrivilegedAccountFirstDevice { account, device },
                ..
            } = row
            else {
                continue;
            };
            let account = if let Some(account) = current.get(&account) {
                *account
            } else {
                let found = dai.follow_account_aliases(txn, customer, account)?;
                current.insert(account, found);
                found
            };
            if accounts.contains(&account) {
                let device = self.current(device)?;
                self.first_uses.push(FirstUse {
                    number,
                    observed_at,
                    account,
                    device,
                });
            }
        }
        Ok(())
    }

    /// Takes the use `used` back from the devices its account used, and from the
    /// change feed.
    fn take_back_use(&mut self, used: Use) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let Use { account, start, .. } = used;
        let current = self.current(used.device)?;
        let mut was_first = false;
        // A split has copied the row, so that of another device can hold the use.
        for (key, _, device) in dai.account_device_keys(txn, &account_key(customer, account))? {
            let Some(row) = Dai::get_row::<AccountDeviceRow>(txn, &dai.account_devices, &key)?
            else {
                continue;
            };
            if row.first != start && row.last != start {
                continue;
            }
            was_first |= device == current && row.first == start;
            let others = self.uses_left(account, [device, current].into(), row, start)?;
            match without_use(row, start, &others) {
                Some(left) if left == row => {}
                Some(left) => Dai::put_row(txn, &dai.account_devices, &key, &left)?,
                None => Dai::delete_row(txn, &dai.account_devices, &key)?,
            }
        }
        self.settle_first_use(account, current, start, was_first)
    }

    /// Returns the first and last time of each use by `account` of one of
    /// `devices` that is stored otherwise than in `row`, and that can be in it
    /// without the one at `start`.
    fn uses_left(
        &mut self,
        account: Uuid,
        devices: BTreeSet<Uuid>,
        row: AccountDeviceRow,
        start: i64,
    ) -> Result<Vec<(i64, i64)>> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        // A use on a later date would have moved the last time.
        let to = if row.last == start {
            end_of_date(start)
        } else {
            i64::MAX
        };
        let mut uses = Vec::new();
        for (time, session) in dai.sessions_of_account(txn, customer, account, (row.first, to))? {
            if let Some(device) = session.counted_on
                && devices.contains(&self.current(device)?)
            {
                uses.push((time, time));
            }
        }
        let dated = |date| {
            let key = KeyWriter::default().u32(customer).uuid(account);
            key.date(date).finish()
        };
        let (oldest, end) = (date_of(row.first)?, date_of(to)?.saturating_add(1));
        for (key, value) in Dai::scan_range(&dai.logons, txn, &dated(oldest), &dated(end))? {
            let (_, key) = decode_logon_key(&key)?;
            let logon: LogonRow = crate::tables::deserialize(&value)?;
            let is_authenticated = [LogonProtocol::Kerberos, LogonProtocol::Ntlm]
                .iter()
                .any(|protocol| protocol.number() == key.protocol)
                && logon.success > 0;
            if is_authenticated
                && let Some(device) = device_of(&key.source)
                && devices.contains(&self.current(device)?)
            {
                uses.push((logon.first_seen, logon.last_seen));
            }
        }
        for device in devices {
            for (key, value) in
                Dai::scan(&dai.device_accounts, txn, &device_prefix(customer, device))?
            {
                let session: RadiusAccountRow = crate::tables::deserialize(&value)?;
                if session.account == account {
                    uses.push((radius_start(&key)?, session.last));
                }
            }
        }
        uses.retain(|(first, last)| *last >= row.first && *first <= to);
        Ok(uses)
    }

    /// Settles the change of the first use of `device` by `account` that the use
    /// at `start` may have written, or kept another from writing if it
    /// `was_first`.
    fn settle_first_use(
        &mut self,
        account: Uuid,
        device: Uuid,
        start: i64,
        was_first: bool,
    ) -> Result<()> {
        let (dai, txn, customer) = (self.dai, self.txn, self.customer);
        let key = account_key(customer, account);
        let Some(row) = Dai::get_row::<AccountRow>(txn, &dai.accounts, &key)? else {
            return Ok(());
        };
        let is_silent =
            |time| is_learning(self.settings, time) || is_learning_since(row.first_seen, time);
        let key = account_device_key(customer, account, device);
        let left = Dai::get_row::<AccountDeviceRow>(txn, &dai.account_devices, &key)?;
        let reported = left.map(|left| left.first).filter(|time| !is_silent(*time));
        let of_pair = |change: &FirstUse| (change.account, change.device) == (account, device);
        let written = self
            .first_uses
            .iter()
            .position(|change| of_pair(change) && change.observed_at == start);
        if let Some(at) = written {
            let change = self.first_uses.swap_remove(at);
            dai.move_change(txn, customer, change.number, reported)?;
            if let Some(observed_at) = reported {
                self.first_uses.push(FirstUse {
                    observed_at,
                    ..change
                });
            }
            return Ok(());
        }
        // Known by a use that was not reported, the next one was not either.
        if let Some(time) = reported
            && was_first
            && is_silent(start)
            && !self.first_uses.iter().any(of_pair)
        {
            let change = FeedChange::first_use(&row, account, device);
            dai.append_changes(txn, customer, self.now, time, vec![change])?;
        }
        Ok(())
    }
}

/// Returns `row` without the use at `start`, given the other `uses` that can be in
/// it, or `None` if there is none.
///
/// A use can be known by a range only. It is then taken to have been at `start`
/// too, so that no use that may be there is taken back.
fn without_use(row: AccountDeviceRow, start: i64, uses: &[(i64, i64)]) -> Option<AccountDeviceRow> {
    let first = if row.first == start {
        uses.iter().map(|(first, _)| (*first).max(start)).min()?
    } else {
        row.first
    };
    let last = if row.last == start {
        let end = end_of_date(start);
        let last = uses.iter().map(|(_, last)| (*last).min(end)).max();
        last.map_or(first, |last| last.max(first))
    } else {
        row.last
    };
    Some(AccountDeviceRow { first, last })
}

/// Returns the last time of the UTC date of `time`.
fn end_of_date(time: i64) -> i64 {
    let start = time.div_euclid(DAY).saturating_mul(DAY);
    start.saturating_add(DAY - 1)
}

/// Returns the start in the `dai device accounts` key `key`.
fn radius_start(key: &[u8]) -> Result<i64> {
    let mut reader = super::super::KeyReader::new(key);
    reader.u32()?;
    reader.uuid()?;
    reader.i64()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOON: i64 = 20 * DAY + DAY / 2;

    fn row(first: i64, last: i64) -> AccountDeviceRow {
        AccountDeviceRow { first, last }
    }

    #[test]
    fn a_use_taken_back_leaves_the_others() {
        let (before, after) = (NOON - DAY, NOON + 5);
        let next = end_of_date(NOON) + 9;
        for (stored, uses, expected) in [
            // The only one.
            (row(NOON, NOON), vec![], None),
            // Those of the same date did not move the last time.
            (
                row(NOON, NOON),
                vec![(after, after), (after + 1, after + 1)],
                Some(row(after, after + 1)),
            ),
            (
                row(NOON, next),
                vec![(after, after), (next, next)],
                Some(row(after, next)),
            ),
            (
                row(before, NOON),
                vec![(before, before), (before + 1, before + 1)],
                Some(row(before, before + 1)),
            ),
            // What gave the first time is not stored any longer.
            (row(before, NOON), vec![], Some(row(before, before))),
            // Ranges that hold the time.
            (row(NOON, NOON), vec![(before, NOON)], Some(row(NOON, NOON))),
            (
                row(before, NOON),
                vec![(before, next)],
                Some(row(before, end_of_date(NOON))),
            ),
        ] {
            assert_eq!(without_use(stored, NOON, &uses), expected, "{uses:?}");
        }
    }
}
