//! The time line of one IP address at the sites of a policy: its claims, read
//! as far as they are needed, and which device has which time of it.

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::IpAddr,
};

use anyhow::{Context, Result};
use rocksdb::IteratorMode;
use uuid::Uuid;

use super::super::{
    Dai, DaiRead, Snapshot,
    device::{
        BindingRow, DeviceRow, FixedIpRow, address_key, binding_key, decode_binding_key, device_key,
    },
    shared_ip::SharedIpRow,
};
use super::rules::{Claim, Days, Range, clip, without};

/// A period in which a policy had one site.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Period {
    pub(super) from: i64,
    pub(super) to: i64,
    pub(super) site: String,
}

/// What every read of one call shares.
pub(super) struct Reads<'a> {
    pub(super) dai: &'a Dai<'a>,
    pub(super) snapshot: &'a Snapshot<'a>,
    pub(super) customer: u32,
    pub(super) now: i64,
    pub(super) days: Days,
    /// The periods of the policy, in order and without a gap, two of one site
    /// never next to each other.
    pub(super) periods: Vec<Period>,
    /// The asked window.
    pub(super) window: Range,
    /// The whole days that the asked range touches.
    pub(super) range: Range,
    /// The site the policy has at the end of the window.
    pub(super) end_site: String,
    /// The current device of each device id read so far.
    current: BTreeMap<Uuid, Uuid>,
    /// The stored row of each of them, and of each device of the answer, if it
    /// has one. It is decoded only if it is needed.
    devices: BTreeMap<Uuid, Option<Vec<u8>>>,
    /// The last bindings before the days of the call that [`Self::may_reach`] has
    /// read, by the address and the index of the period, until the line of the
    /// address takes them.
    probed: BTreeMap<(IpAddr, usize), LastBinding>,
}

/// The last binding of an address at a site before some time, with its start.
type LastBinding = Option<(i64, BindingRow)>;

/// What an operator declared of an address at a site.
struct Declared {
    /// The device the address is fixed to.
    fixed: Option<Uuid>,
    /// Whether the address is declared shared now.
    is_shared: bool,
    /// When it was declared shared, at any time up to now.
    shared: Vec<Range>,
}

/// The time a claim has of its address within the days of a call.
#[derive(Clone, Debug)]
pub(super) struct Held {
    pub(super) device: Uuid,
    /// The start of the claim. The time before it is inherited.
    pub(super) start: i64,
    pub(super) shared_adapter: bool,
    /// The times, in order and apart.
    pub(super) times: Vec<Range>,
}

/// Where the reading of a line goes on.
#[derive(Clone, Copy, Debug)]
struct Position {
    /// The index of the period.
    period: usize,
    /// The first start of a binding not read yet, or `None` if the period was
    /// not begun.
    from: Option<i64>,
}

/// The time line of one address.
pub(super) struct Line {
    ip: IpAddr,
    /// What was declared of the address at each site of the policy.
    declared: BTreeMap<String, Declared>,
    /// The claims in order, from the last one that starts before the days of the
    /// call on.
    claims: Vec<Claim>,
    /// Whether no claim is before the first of `claims`.
    is_from_first: bool,
    /// Where the claims after those read start; `None` once all are read.
    next: Option<Position>,
    /// The effective end and the current device of each binding read at the site
    /// the policy has at the end of the window, by its start.
    lookup: BTreeMap<i64, (i64, Uuid)>,
    /// The time each claim has, in the order of the claims.
    pub(super) held: Vec<Held>,
    /// The days in which more than one device has the address.
    pub(super) mixed: BTreeSet<i128>,
    /// The times within the window at which `dai_resolve` gives a device at the
    /// site the policy has at the end of the window, in order, with the device.
    pub(super) bound: Vec<(Range, Uuid)>,
    /// Whether `held`, `mixed` and `bound` are set.
    is_finished: bool,
}

impl<'a> Reads<'a> {
    pub(super) fn new(
        (dai, snapshot): (&'a Dai<'a>, &'a Snapshot<'a>),
        (customer, now): (u32, i64),
        periods: Vec<Period>,
        end_site: String,
        window: Range,
        history_from: i64,
    ) -> Self {
        let days = Days::new(window.0);
        let range = (
            days.start(days.of(history_from)),
            days.start(days.last(window.0, window.1) + 1),
        );
        Self {
            dai,
            snapshot,
            customer,
            now,
            days,
            periods,
            window,
            range,
            end_site,
            current: BTreeMap::new(),
            devices: BTreeMap::new(),
            probed: BTreeMap::new(),
        }
    }

    /// Returns the current device of the device id `device`.
    fn current(&mut self, device: Uuid) -> Result<Uuid> {
        if let Some(current) = self.current.get(&device) {
            return Ok(*current);
        }
        let current = if self.device_row(device)?.is_some() {
            device
        } else {
            self.dai
                .alias_in(self.snapshot, self.customer, device)?
                .unwrap_or(device)
        };
        self.current.insert(device, current);
        Ok(current)
    }

    /// Returns the row of `device` as it is stored, if it has one. It is read once.
    fn device_row(&mut self, device: Uuid) -> Result<Option<&[u8]>> {
        let row = match self.devices.entry(device) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let key = device_key(self.customer, device);
                let row = self.snapshot.value(&self.dai.devices, &key);
                entry.insert(row.context("cannot read DAI devices")?)
            }
        };
        Ok(row.as_deref())
    }

    /// Returns the addresses fixed to `device`, each with its site.
    pub(super) fn fixed_ips(&mut self, device: Uuid) -> Result<BTreeSet<(String, IpAddr)>> {
        let Some(row) = self.device_row(device)? else {
            return Ok(BTreeSet::new());
        };
        let row: DeviceRow = super::super::super::deserialize(row)?;
        Ok(row.fixed_ips)
    }

    /// Reads what was declared of `ip` at `site`.
    fn declared(&mut self, site: &str, ip: IpAddr) -> Result<Declared> {
        let key = address_key(self.customer, site, ip);
        let fixed = Dai::value_in::<FixedIpRow>(self.snapshot, &self.dai.fixed_ips, &key)?;
        let shared =
            Dai::value_in::<Vec<StoredTime>>(self.snapshot, &self.dai.shared_ip_history, &key)?;
        Ok(Declared {
            fixed: fixed.map(|device| self.current(device)).transpose()?,
            is_shared: Dai::value_in::<SharedIpRow>(self.snapshot, &self.dai.shared_ips, &key)?
                .is_some_and(|row| row.declared_at <= self.now),
            shared: shared
                .unwrap_or_default()
                .into_iter()
                .filter(|(from, _)| *from <= self.now)
                .map(|(from, to)| (from, to.unwrap_or(i64::MAX)))
                .collect(),
        })
    }

    /// Returns the last binding of (`site`, `ip`) that starts before `before`.
    fn last_before(
        &self,
        site: &str,
        ip: IpAddr,
        before: i64,
    ) -> Result<Option<(i64, BindingRow)>> {
        let from = address_key(self.customer, site, ip);
        let to = binding_key(self.customer, site, ip, before);
        Dai::range_where(
            self.snapshot,
            &self.dai.bindings,
            (&from, &to),
            true,
            1,
            |_, _| Ok(true),
        )?
        .into_iter()
        .next()
        .map(|(key, value)| decode_binding(&key, &value))
        .transpose()
    }

    /// Returns the last binding of `ip` in the period `at` that starts before the days
    /// of the call.
    fn last_before_days(&self, at: usize, ip: IpAddr) -> Result<LastBinding> {
        let period = self.periods.get(at).context("there is no such period")?;
        self.last_before(&period.site, ip, period.to.min(self.range.0))
    }

    /// Returns whether the last binding of `ip` before the days of the call in one of
    /// the periods is of `device` and lasts into those days. Without one, only an
    /// address fixed to `device` can have a claim of it that does.
    ///
    /// The bindings read for that are kept for the line of `ip`.
    pub(super) fn may_reach(&mut self, ip: IpAddr, device: Uuid) -> Result<bool> {
        let from = self.range.0;
        let begun: Vec<i64> = self
            .periods
            .iter()
            .map(|period| period.from)
            .take_while(|begun| *begun < from)
            .collect();
        for (at, begun) in begun.into_iter().enumerate() {
            if !self.probed.contains_key(&(ip, at)) {
                let last = self.last_before_days(at, ip)?;
                self.probed.insert((ip, at), last);
            }
            let last = self.probed.get(&(ip, at)).and_then(Option::as_ref);
            let Some((start, end, of)) =
                last.map(|(start, row)| (*start, row.effective_end(), row.device))
            else {
                continue;
            };
            if self.days.last(start.max(begun), end) >= self.days.of(from)
                && self.current(of)? == device
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the bindings of (`site`, `ip`) that start in `starts`, in order.
    /// Each is read when it is asked for.
    fn bindings(
        &self,
        site: &str,
        ip: IpAddr,
        starts: Range,
    ) -> impl Iterator<Item = Result<(i64, BindingRow)>> + use<'a> {
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(
            binding_key(self.customer, site, ip, starts.0)
                ..binding_key(self.customer, site, ip, starts.1),
        );
        self.snapshot
            .iter_rows(&self.dai.bindings, opts, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read DAI bindings")?;
                decode_binding(&key, &value)
            })
    }

    /// Reads what was declared of `ip` and its last claim that starts before the
    /// days of the call. [`Line::finish`] reads the rest of the line.
    pub(super) fn begin(&mut self, ip: IpAddr) -> Result<Line> {
        let sites: BTreeSet<String> = self
            .periods
            .iter()
            .map(|period| period.site.clone())
            .collect();
        let mut declared = BTreeMap::new();
        for site in sites {
            let of_site = self.declared(&site, ip)?;
            declared.insert(site, of_site);
        }
        let mut line = Line {
            ip,
            declared,
            claims: Vec::new(),
            is_from_first: true,
            next: None,
            lookup: BTreeMap::new(),
            held: Vec::new(),
            mixed: BTreeSet::new(),
            bound: Vec::new(),
            is_finished: false,
        };
        line.read_first(self, self.range.0)?;
        Ok(line)
    }
}

/// A shared time as it is stored; one without an end goes on.
type StoredTime = (i64, Option<i64>);

/// Returns the start and the row of a stored binding.
fn decode_binding(key: &[u8], value: &[u8]) -> Result<(i64, BindingRow)> {
    let (_, _, _, start) = decode_binding_key(key)?;
    Ok((start, super::super::super::deserialize(value)?))
}

impl Line {
    fn fixed(&self, period: &Period) -> Option<Uuid> {
        self.declared.get(&period.site)?.fixed
    }

    /// Reads on as far as it decides who has the address in the days of the call,
    /// and finds who has it, unless that was done before.
    pub(super) fn finish(&mut self, reads: &mut Reads<'_>) -> Result<()> {
        if !self.is_finished {
            self.read_to(reads, reads.range.1)?;
            self.set_held(reads);
            self.set_bound(reads)?;
            self.is_finished = true;
        }
        Ok(())
    }

    /// Returns whether the last claim that starts before `from`, the start of the
    /// days of the call, is one of `device` that can have time in them. Any claim
    /// before it has none.
    ///
    /// Only what starts before those days is looked at, so this can be asked of a
    /// line that is not finished.
    pub(super) fn reaches(&self, from: i64, device: Uuid, days: Days) -> bool {
        self.claims
            .iter()
            .rev()
            .find(|claim| claim.start < from)
            // Only a later claim of the same device gives it time after the day it
            // ends on.
            .is_some_and(|claim| claim.device == device && claim.last_border(days) > from)
    }

    /// Reads the last claim that starts before `from`, and puts the position at
    /// the claims from there on.
    fn read_first(&mut self, reads: &mut Reads<'_>, from: i64) -> Result<()> {
        // The period that has `from`, whose bindings before that are read here.
        let current = reads
            .periods
            .iter()
            .position(|period| period.to > from)
            .unwrap_or(reads.periods.len());
        self.next = Some(Position {
            period: current,
            from: reads
                .periods
                .get(current)
                .filter(|period| period.from < from)
                .map(|_| from),
        });
        let earlier: Vec<(usize, Period)> = reads
            .periods
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, period)| period.from < from)
            .rev()
            .collect();
        for (at, period) in earlier {
            let last = match reads.probed.remove(&(self.ip, at)) {
                Some(last) => last,
                None => reads.last_before_days(at, self.ip)?,
            };
            if let Some((start, row)) = last
                && let Some(claim) = self.cut(reads, &period, start, &row)?
            {
                // Of a fixed address too, what is before it is not needed.
                self.push(&period, claim);
            }
            if period.to <= from {
                self.fill(&period, period.to);
            }
            // A fixed address has a claim everywhere in the period. The one of
            // the fixed device that has `from` is added with what follows it.
            if !self.claims.is_empty() || self.fixed(&period).is_some() {
                self.is_from_first = false;
                break;
            }
        }
        Ok(())
    }

    /// Reads on until a claim is read that starts at or after `until`, or all
    /// are.
    fn read_to(&mut self, reads: &mut Reads<'_>, until: i64) -> Result<()> {
        while let Some(Position { period: at, from }) = self.next {
            if self.claims.last().is_some_and(|last| last.start >= until) {
                break;
            }
            let Some(period) = reads.periods.get(at).cloned() else {
                self.next = None;
                break;
            };
            if from.is_none()
                && let Some((start, row)) = reads.last_before(&period.site, self.ip, period.from)?
            {
                self.add(reads, &period, start, &row)?;
            }
            let from = from.unwrap_or(period.from);
            let mut stopped = None;
            for binding in reads.bindings(&period.site, self.ip, (from, period.to)) {
                let (start, row) = binding?;
                self.add(reads, &period, start, &row)?;
                if start >= until {
                    stopped = Some(start.saturating_add(1));
                    break;
                }
            }
            self.next = Some(if stopped.is_some() {
                Position {
                    period: at,
                    from: stopped,
                }
            } else {
                self.fill(&period, period.to);
                Position {
                    period: at + 1,
                    from: None,
                }
            });
        }
        Ok(())
    }

    /// Returns the binding `row` that starts at `start` as `period` cuts it, if
    /// any of it is in there, and keeps it for the lookup.
    fn cut(
        &mut self,
        reads: &mut Reads<'_>,
        period: &Period,
        start: i64,
        row: &BindingRow,
    ) -> Result<Option<Claim>> {
        let device = reads.current(row.device)?;
        if period.site == reads.end_site {
            self.lookup.insert(start, (row.effective_end(), device));
        }
        let range = (period.from, period.to);
        Ok(Claim::of_binding(start, row, device, range))
    }

    /// Adds the binding `row` that starts at `start`, as `period` cuts it, after
    /// everything of the period before it was added.
    fn add(
        &mut self,
        reads: &mut Reads<'_>,
        period: &Period,
        start: i64,
        row: &BindingRow,
    ) -> Result<()> {
        if let Some(claim) = self.cut(reads, period, start, row)? {
            self.fill(period, claim.start);
            self.push(period, claim);
        }
        Ok(())
    }

    /// Adds `claim`, a binding within `period`. If the address is fixed there, it
    /// is certain for its whole length (rule 2).
    fn push(&mut self, period: &Period, claim: Claim) {
        if self.fixed(period).is_none() {
            self.claims.push(claim);
        } else if claim.start < claim.end {
            let time = (claim.start, claim.end);
            self.claims
                .push(Claim::certain(time, claim.device, claim.shared_adapter));
        }
    }

    /// Gives the time of `period` up to `to` that no claim has to the device the
    /// address is fixed to in the period, if there is one (rule 2).
    fn fill(&mut self, period: &Period, to: i64) {
        let Some(device) = self.fixed(period) else {
            return;
        };
        let from = self
            .claims
            .last()
            .map_or(period.from, |last| last.end.max(period.from));
        if from < to {
            self.claims.push(Claim::certain((from, to), device, false));
        }
    }

    /// Returns the time the claim of the index has, rules 3 to 7.
    fn time_of(&self, index: usize, days: Days) -> Option<Range> {
        let claim = self.claims.get(index)?;
        let before = index
            .checked_sub(1)
            .and_then(|before| self.claims.get(before));
        let from = match before {
            Some(before) => before.border(claim, days),
            None if self.is_from_first => i64::MIN,
            None => claim.start,
        };
        let to = match self.claims.get(index + 1) {
            Some(next) => claim.border(next, days),
            None if self.next.is_none() => claim.last_border(days),
            // The claims after it are not read, and it starts after the days of
            // the call.
            None => claim.start,
        };
        Some((from, to))
    }

    /// Divides the days of the call among the claims by rules 1 to 7, and finds
    /// the days several devices have.
    fn set_held(&mut self, reads: &Reads<'_>) {
        let shared: Vec<Range> = reads
            .periods
            .iter()
            .filter_map(|period| Some((period, self.declared.get(&period.site)?)))
            .flat_map(|(period, declared)| {
                let time = (period.from, period.to);
                let now = declared.is_shared.then_some(time);
                let earlier = declared.shared.iter().filter_map(move |&at| clip(at, time));
                now.into_iter().chain(earlier)
            })
            .filter_map(|time| clip(time, reads.range))
            .collect();
        self.held = (0..self.claims.len())
            .filter_map(|index| {
                let claim = self.claims.get(index)?;
                let time = clip(self.time_of(index, reads.days)?, reads.range)?;
                let times = without(vec![time], &shared);
                (!times.is_empty()).then_some(Held {
                    device: claim.device,
                    start: claim.start,
                    shared_adapter: claim.shared_adapter,
                    times,
                })
            })
            .collect();
        let mut before: Option<(Range, Uuid)> = None;
        for held in &self.held {
            for &time in &held.times {
                if let Some((earlier, device)) = before
                    && device != held.device
                {
                    let day = reads.days.of(time.0);
                    if reads.days.last(earlier.0, earlier.1) == day {
                        self.mixed.insert(day);
                    }
                }
                before = Some((time, held.device));
            }
        }
    }

    /// Finds the device `dai_resolve` gives at each time of the window, at the
    /// site the policy has at the end of it.
    fn set_bound(&mut self, reads: &mut Reads<'_>) -> Result<()> {
        let (from, to) = reads.window;
        let (fixed, is_shared) = self
            .declared
            .get(&reads.end_site)
            .map_or((None, false), |declared| {
                (declared.fixed, declared.is_shared)
            });
        if is_shared {
            return Ok(());
        }
        // The bindings from before the policy got the site are not on the line.
        let since = reads
            .periods
            .iter()
            .rev()
            .find(|period| period.from < to)
            .map_or(from, |period| period.from);
        if since > from {
            let site = reads.end_site.clone();
            let last = reads.last_before(&site, self.ip, from)?;
            let within: Vec<_> = reads
                .bindings(&site, self.ip, (from, since))
                .collect::<Result<_>>()?;
            for (start, row) in last.into_iter().chain(within) {
                let device = reads.current(row.device)?;
                self.lookup.insert(start, (row.effective_end(), device));
            }
        }
        let mut done = from;
        let mut lookup = self.lookup.iter().peekable();
        while let Some((&start, &(end, device))) = lookup.next() {
            // Of two in effect at once, the later one is taken.
            let end = lookup.peek().map_or(end, |(next, _)| end.min(**next));
            let Some(time) = clip((start, end), (done, to)) else {
                continue;
            };
            if let Some(fixed) = fixed
                && done < time.0
            {
                self.bound.push(((done, time.0), fixed));
            }
            self.bound.push((time, device));
            done = time.1;
        }
        if let Some(fixed) = fixed
            && done < to
        {
            self.bound.push(((done, to), fixed));
        }
        Ok(())
    }

    /// Returns whether `device`, which got another address at `start`, had given
    /// up this one before, as rule 8 decides it.
    pub(super) fn was_given_up(
        &mut self,
        reads: &mut Reads<'_>,
        device: Uuid,
        start: i64,
    ) -> Result<bool> {
        self.read_to(reads, start)?;
        let earlier = self.claims.iter().enumerate().rev();
        Ok(earlier
            .skip_while(|(_, claim)| claim.start >= start)
            .find(|(_, claim)| claim.device == device)
            .is_some_and(|(index, claim)| {
                let next = self.claims.get(index + 1).map(|next| next.start);
                reads.days.of(claim.start) != reads.days.of(start)
                    && claim.certain_end(next) < start
            }))
    }
}
