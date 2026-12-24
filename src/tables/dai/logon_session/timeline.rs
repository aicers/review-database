//! When the sessions of one endpoint end, decided in memory.
//!
//! [`Timeline::settle`] gives each session the earliest end the rules allow (see
//! the parent module) from the sessions, the `end`s that count and the last boot
//! of the endpoint, whatever order they became known in. What it is not given,
//! because it was not read, it does not decide anew: a session keeps the end it
//! has unless an earlier one is found, or a second start moved the time from
//! which its rules count.

use std::collections::HashMap;

use review_protocol::types::{DaiHostOsFamily, DaiHostSession};
use uuid::Uuid;

use super::{
    super::{
        host::{ObservationId, ObservationRow},
        observation::IdHash,
    },
    Closer, DaiLogonEndReason, EndRow, MINUTE, SESSION_AGE, SecondStart, SessionRow,
};

/// The least time after the later start of a session at which the last boot of
/// a Windows endpoint, itself excluded, is a reboot since: 2 minutes. The clocks
/// of the two records can differ by some of it.
const BOOT_MARGIN: i64 = 2 * MINUTE;
/// The most time between the two starts of one logon: 1 minute.
const PAIR_GAP: u64 = MINUTE.unsigned_abs();

/// A session of the endpoint.
#[derive(Clone, Debug)]
pub(super) struct Session {
    /// The start and the hash of the session number in its key.
    pub(super) start: i64,
    pub(super) hash: IdHash,
    pub(super) row: SessionRow,
    /// The row as it is stored, `None` for a new session.
    pub(super) stored: Option<SessionRow>,
}

impl Session {
    /// Returns the time the rules count from: the later of its starts.
    fn later_start(&self) -> i64 {
        self.row.later_start(self.start)
    }

    /// Returns each number of the session with the time it started.
    fn numbers(&self) -> impl Iterator<Item = (DaiHostSession, i64)> {
        let second = self.row.second.map(|second| (second.number, second.start));
        [(self.row.number, self.start)].into_iter().chain(second)
    }

    /// Returns whether a reboot or the reuse of a number at `time` can have
    /// ended the session.
    fn can_end_by(&self, reason: DaiLogonEndReason, time: i64) -> bool {
        let start = self.later_start();
        let margin = match (reason, self.row.system) {
            (DaiLogonEndReason::Reboot, DaiHostOsFamily::Windows) => BOOT_MARGIN,
            _ => 0,
        };
        time > start.saturating_add(margin) && time <= start.saturating_add(SESSION_AGE)
    }
}

/// What is known of an `end` before the sessions are settled.
#[derive(Clone, Debug)]
pub(super) enum EndState {
    /// It is being applied.
    Unapplied(ObservationRow),
    /// It waits.
    Waiting(ObservationRow),
    /// It closes the session of this position. Its observation may be deleted.
    Closing(usize),
}

/// An `end` that counts.
#[derive(Clone, Debug)]
pub(super) struct End {
    pub(super) id: ObservationId,
    pub(super) number: DaiHostSession,
    pub(super) time: i64,
    pub(super) state: EndState,
}

impl End {
    /// Returns the `end` as the row of the session it closes names it.
    fn closer(&self) -> Closer {
        Closer {
            number: self.number,
            slot_start: self.id.slot_start,
            hash: self.id.hash,
            send_id: self.id.send_id,
        }
    }
}

/// What is known of the sessions of one endpoint.
#[derive(Clone, Debug, Default)]
pub(super) struct Timeline {
    /// The ranges of start times, both ends included, whose sessions were read.
    pub(super) read: Vec<(i64, i64)>,
    pub(super) sessions: Vec<Session>,
    pub(super) ends: Vec<End>,
    /// The last boot by the usable os table of a Windows endpoint.
    pub(super) last_boot: Option<i64>,
}

/// The end decided for a session.
#[derive(Clone, Debug, Default)]
struct Decision {
    /// The time of the earliest `end` that belongs to it.
    logoff: Option<i64>,
    end: Option<(i64, DaiLogonEndReason)>,
    /// The `end`s that close it.
    closers: Vec<Closer>,
}

impl Timeline {
    /// Adds the stored session `row` of `endpoint`, whose key has `start` and
    /// `hash`, with the `end`s that close it.
    pub(super) fn add_stored(
        &mut self,
        (customer, endpoint): (u32, Uuid),
        (start, hash): (i64, IdHash),
        row: SessionRow,
    ) {
        let position = self.sessions.len();
        if let Some(end) = &row.end {
            self.ends.extend(end.closers.iter().map(|closer| End {
                id: closer.observation(customer, endpoint),
                number: closer.number,
                time: end.time,
                state: EndState::Closing(position),
            }));
        }
        self.sessions.push(Session {
            start,
            hash,
            stored: Some(row.clone()),
            row,
        });
    }

    /// Takes the start of `number` at `time`, whose observation names `linked`,
    /// if it makes no session of its own: it is stored already, or it is the
    /// second one of a logon, whose session then gets the number. Returns
    /// whether it did.
    ///
    /// Of several sessions it could join it joins the one that started closest
    /// to it.
    pub(super) fn takes_start(
        &mut self,
        number: DaiHostSession,
        linked: Option<DaiHostSession>,
        time: i64,
    ) -> bool {
        let known = |session: &Session| session.numbers().any(|held| held == (number, time));
        if self.sessions.iter().any(known) {
            return true;
        }
        let first = self
            .sessions
            .iter_mut()
            .filter(|session| {
                session.row.second.is_none()
                    && linked == Some(session.row.number)
                    && session.row.linked == Some(number)
                    && session.start.abs_diff(time) <= PAIR_GAP
            })
            .min_by_key(|session| (session.start.abs_diff(time), session.start, session.hash));
        let Some(session) = first else {
            return false;
        };
        session.row.second = Some(SecondStart {
            number,
            start: time,
        });
        true
    }

    /// Gives every session its end and returns, for each of `ends`, whether it
    /// closes one.
    pub(super) fn settle(&mut self) -> Vec<bool> {
        let mut decisions = vec![Decision::default(); self.sessions.len()];
        let later_starts = Starts::of(&self.sessions, |session, _| session.later_start());
        let owners: Vec<Option<usize>> = self
            .ends
            .iter()
            .map(|end| self.owner(end, &later_starts))
            .collect();
        for (end, owner) in self.ends.iter().zip(&owners) {
            if let Some(decision) = owner.and_then(|owner| decisions.get_mut(owner)) {
                let earliest = decision.logoff.map_or(end.time, |time| time.min(end.time));
                decision.logoff = Some(earliest);
            }
        }

        let number_starts = Starts::of(&self.sessions, |_, start| start);
        let boots = BootRecords::of(&self.sessions, &self.ends);
        for (session, decision) in self.sessions.iter().zip(&mut decisions) {
            let logoff = decision
                .logoff
                .map(|time| (time, DaiLogonEndReason::Logoff));
            let estimated = self.estimated_end(session, &number_starts, &boots);
            // At one time the reason listed first applies.
            decision.end = logoff.into_iter().chain(estimated).min();
        }

        let mut closing = Vec::with_capacity(self.ends.len());
        for (end, owner) in self.ends.iter().zip(owners) {
            let closed = owner
                .and_then(|owner| decisions.get_mut(owner))
                .filter(|decision| decision.end == Some((end.time, DaiLogonEndReason::Logoff)));
            closing.push(closed.is_some());
            if let Some(decision) = closed {
                decision.closers.push(end.closer());
            }
        }
        for (session, decision) in self.sessions.iter_mut().zip(decisions) {
            session.row.end = decision
                .end
                .map(|(time, reason)| EndRow::new(time, reason, decision.closers));
        }
        closing
    }

    /// Returns the position of the session `end` belongs to: the latest one
    /// with its number that started before it, at most 30 days earlier.
    ///
    /// If not every session that could be it was read, an `end` that closes one
    /// stays with that, and one that waits goes on waiting: nothing being
    /// applied changes to which session it belongs.
    fn owner(&self, end: &End, later_starts: &Starts) -> Option<usize> {
        let (start, owner) = later_starts.last_before(end.number, end.time)?;
        if end.time > start.saturating_add(SESSION_AGE) {
            return None;
        }
        // The start in the key can be up to a minute before the later one.
        let is_read = self.read.iter().any(|(from, to)| {
            from.saturating_add(MINUTE) <= start && end.time.saturating_sub(1) <= *to
        });
        match end.state {
            _ if is_read => Some(owner),
            EndState::Closing(session) => Some(session),
            EndState::Unapplied(_) | EndState::Waiting(_) => None,
        }
    }

    /// Returns the earliest end of `session` that is no logoff, if one is
    /// known, the one it has included. The time after which it is expired is
    /// left to its readers.
    fn estimated_end(
        &self,
        session: &Session,
        number_starts: &Starts,
        boots: &BootRecords,
    ) -> Option<(i64, DaiLogonEndReason)> {
        let start = session.later_start();
        let stored = session.row.end.as_ref().map(|end| (end.time, end.reason));
        let stored = stored.filter(|(_, reason)| *reason != DaiLogonEndReason::Logoff);
        let reboot = match session.row.system {
            DaiHostOsFamily::Windows => self.last_boot,
            DaiHostOsFamily::Linux => boots.next_other(session, start),
        };
        let reused = session
            .numbers()
            .filter_map(|(number, _)| number_starts.first_after(number, start))
            .min();
        [
            stored,
            reboot.map(|time| (time, DaiLogonEndReason::Reboot)),
            reused.map(|time| (time, DaiLogonEndReason::Reused)),
        ]
        .into_iter()
        .flatten()
        .filter(|(time, reason)| session.can_end_by(*reason, *time))
        .min()
    }
}

/// The start times of the sessions with each number, in time order, each with
/// the position of its session.
struct Starts(HashMap<DaiHostSession, Vec<(i64, usize)>>);

impl Starts {
    /// Returns those that `time` gives of a session and of the start of one of
    /// its numbers.
    fn of(sessions: &[Session], time: impl Fn(&Session, i64) -> i64) -> Self {
        let mut starts: HashMap<_, Vec<_>> = HashMap::new();
        for (position, session) in sessions.iter().enumerate() {
            for (number, start) in session.numbers() {
                let of_number = starts.entry(number).or_default();
                of_number.push((time(session, start), position));
            }
        }
        for of_number in starts.values_mut() {
            of_number.sort_unstable();
        }
        Self(starts)
    }

    fn last_before(&self, number: DaiHostSession, time: i64) -> Option<(i64, usize)> {
        let starts = self.0.get(&number)?;
        let before = starts.partition_point(|(start, _)| *start < time);
        starts.get(before.checked_sub(1)?).copied()
    }

    fn first_after(&self, number: DaiHostSession, time: i64) -> Option<i64> {
        let starts = self.0.get(&number)?;
        let after = starts.partition_point(|(start, _)| *start <= time);
        starts.get(after).map(|(start, _)| *start)
    }
}

/// The records of a Linux endpoint that hold a boot ID, in time order.
struct BootRecords(Vec<BootRecord>);

struct BootRecord {
    time: i64,
    boot: Uuid,
    /// The position of the first record after it with another boot ID.
    next_other: usize,
}

/// Returns the boot ID of `number`, if it is of a Linux session.
fn boot_of(number: DaiHostSession) -> Option<Uuid> {
    match number {
        DaiHostSession::Linux { boot_id, .. } => Some(boot_id),
        DaiHostSession::Windows { .. } => None,
    }
}

impl BootRecords {
    fn of(sessions: &[Session], ends: &[End]) -> Self {
        let starts = sessions.iter().flat_map(Session::numbers);
        let ends = ends.iter().map(|end| (end.number, end.time));
        let mut records: Vec<BootRecord> = starts
            .chain(ends)
            .filter_map(|(number, time)| {
                Some(BootRecord {
                    time,
                    boot: boot_of(number)?,
                    next_other: 0,
                })
            })
            .collect();
        records.sort_unstable_by_key(|record| (record.time, record.boot));
        let mut following: Option<(Uuid, usize)> = None;
        let mut next_other = records.len();
        for (position, record) in records.iter_mut().enumerate().rev() {
            if let Some((boot, at)) = following
                && boot != record.boot
            {
                next_other = at;
            }
            record.next_other = next_other;
            following = Some((record.boot, position));
        }
        Self(records)
    }

    /// Returns the time of the first record after `time` with another boot ID
    /// than `session` has.
    fn next_other(&self, session: &Session, time: i64) -> Option<i64> {
        let mut position = self.0.partition_point(|record| record.time <= time);
        while let Some(record) = self.0.get(position) {
            let own = |(number, _)| boot_of(number) == Some(record.boot);
            if !session.numbers().any(own) {
                return Some(record.time);
            }
            position = record.next_other;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use review_protocol::types::{
        DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, HostAccountName,
    };

    use super::{
        super::{READ_AGE, session_hash},
        *,
    };

    const DAY: i64 = 24 * 60 * MINUTE;
    /// What a session of the record at the given time is expected to end by.
    type Ends = BTreeMap<(i64, u64), Option<(i64, DaiLogonEndReason)>>;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Record {
        Start {
            number: u64,
            linked: Option<u64>,
            time: i64,
        },
        End {
            number: u64,
            time: i64,
        },
        /// An os table with this last boot.
        LastBoot(i64),
    }

    /// Numbers of one boot have the same hundreds on Linux.
    fn number_of(system: DaiHostOsFamily, number: u64) -> DaiHostSession {
        match system {
            DaiHostOsFamily::Windows => DaiHostSession::Windows { logon_id: number },
            DaiHostOsFamily::Linux => DaiHostSession::Linux {
                boot_id: Uuid::from_u128(u128::from(number / 100)),
                pid: u32::try_from(number % 100).unwrap(),
            },
        }
    }

    fn plain(number: DaiHostSession) -> u64 {
        match number {
            DaiHostSession::Windows { logon_id } => logon_id,
            DaiHostSession::Linux { boot_id, pid } => {
                u64::try_from(boot_id.as_u128()).unwrap() * 100 + u64::from(pid)
            }
        }
    }

    /// The stored state of an endpoint, changed one record at a time as an
    /// application does.
    struct Endpoint {
        system: DaiHostOsFamily,
        sessions: BTreeMap<(i64, IdHash), SessionRow>,
        waiting: Vec<End>,
        last_boot: Option<i64>,
        applied: u64,
    }

    impl Endpoint {
        fn new(system: DaiHostOsFamily) -> Self {
            Self {
                system,
                sessions: BTreeMap::new(),
                waiting: Vec::new(),
                last_boot: None,
                applied: 0,
            }
        }

        fn row(&self, number: DaiHostSession, linked: Option<DaiHostSession>) -> SessionRow {
            SessionRow {
                account: Uuid::nil(),
                system: self.system,
                way: DaiHostLogonWay::Console,
                number,
                linked,
                second: None,
                remote_ip: None,
                remote_subject: None,
                end: None,
            }
        }

        /// Returns the `end` of `number` at `time` with an observation of its own.
        fn end(&mut self, number: DaiHostSession, time: i64) -> End {
            self.applied += 1;
            let kind = match self.system {
                DaiHostOsFamily::Windows => {
                    review_protocol::types::DaiObservationKind::WindowsLogon
                }
                DaiHostOsFamily::Linux => review_protocol::types::DaiObservationKind::LinuxLogon,
            };
            let row = ObservationRow {
                body: DaiHostObservationBody::Logon {
                    os: self.system,
                    way: DaiHostLogonWay::Console,
                    phase: DaiHostLogonPhase::End,
                    account: HostAccountName {
                        name: String::new(),
                        domain: None,
                        sid: None,
                    },
                    session: Some(number),
                    linked_session: None,
                    remote_ip: None,
                    time: Some(time),
                },
                first_seen: time,
                last_seen: time,
                count: 1,
                received_at: 0,
                waiting_since: None,
            };
            End {
                id: ObservationId {
                    customer: 1,
                    kind,
                    slot_start: 0,
                    endpoint: Uuid::nil(),
                    hash: [0; 16],
                    send_id: self.applied,
                },
                number,
                time,
                state: EndState::Unapplied(row),
            }
        }

        fn apply(&mut self, records: &[Record]) {
            let mut times = Vec::new();
            for record in records {
                match *record {
                    Record::Start { time, .. } | Record::End { time, .. } => times.push(time),
                    Record::LastBoot(time) => {
                        self.last_boot = Some(time);
                        self.settle(vec![(time - READ_AGE, time)], &[]);
                    }
                }
            }
            if !times.is_empty() {
                self.settle(super::super::ranges_around(times), records);
            }
        }

        fn settle(&mut self, read: Vec<(i64, i64)>, records: &[Record]) {
            let mut timeline = Timeline {
                last_boot: self.last_boot,
                ..Timeline::default()
            };
            for (&(start, hash), row) in &self.sessions {
                if read.iter().any(|(from, to)| (*from..=*to).contains(&start)) {
                    timeline.add_stored((1, Uuid::nil()), (start, hash), row.clone());
                }
            }
            timeline.read = read;
            timeline.ends.append(&mut self.waiting);
            for record in records {
                match *record {
                    Record::Start {
                        number,
                        linked,
                        time,
                    } => {
                        let number = number_of(self.system, number);
                        let linked = linked.map(|linked| number_of(self.system, linked));
                        if !timeline.takes_start(number, linked, time) {
                            timeline.sessions.push(Session {
                                start: time,
                                hash: session_hash(&number).unwrap(),
                                row: self.row(number, linked),
                                stored: None,
                            });
                        }
                    }
                    Record::End { number, time } => {
                        let end = self.end(number_of(self.system, number), time);
                        timeline.ends.push(end);
                    }
                    Record::LastBoot(_) => {}
                }
            }
            let closing = timeline.settle();
            for (mut end, closes) in timeline.ends.into_iter().zip(closing) {
                if closes {
                    continue;
                }
                if let EndState::Closing(_) = end.state {
                    let EndState::Unapplied(row) = self.end(end.number, end.time).state else {
                        unreachable!("a new end is unapplied");
                    };
                    end.state = EndState::Waiting(row);
                } else if let EndState::Unapplied(row) = end.state {
                    end.state = EndState::Waiting(row);
                }
                self.waiting.push(end);
            }
            for session in timeline.sessions {
                self.sessions
                    .insert((session.start, session.hash), session.row);
            }
        }

        /// Returns the end of the session of each start.
        fn ends(&self, now: i64) -> Ends {
            let mut ends = Ends::new();
            for (&(start, _), row) in &self.sessions {
                let end = row.end_at(start, now);
                ends.insert((start, plain(row.number)), end);
                if let Some(second) = row.second {
                    ends.insert((second.start, plain(second.number)), end);
                }
            }
            ends
        }
    }

    /// Returns what the rules say of `records`, each taken literally, as of `now`.
    fn by_the_rules(system: DaiHostOsFamily, records: &[Record], now: i64) -> Ends {
        let mut sessions: Vec<Vec<(u64, i64)>> = Vec::new();
        let mut open: Vec<(u64, u64, i64, usize)> = Vec::new();
        let mut ends = Vec::new();
        let mut last_boot = None;
        for record in records {
            match *record {
                Record::Start {
                    number,
                    linked,
                    time,
                } => {
                    let other = open.iter().position(|&(first, names, start, _)| {
                        linked == Some(first) && names == number && (time - start).abs() <= MINUTE
                    });
                    if let Some(other) = other {
                        let (_, _, _, session) = open.remove(other);
                        sessions[session].push((number, time));
                    } else {
                        if let Some(linked) = linked {
                            open.push((number, linked, time, sessions.len()));
                        }
                        sessions.push(vec![(number, time)]);
                    }
                }
                Record::End { number, time } => ends.push((number, time)),
                Record::LastBoot(time) => last_boot = Some(time),
            }
        }
        let later = |session: &Vec<(u64, i64)>| session.iter().map(|(_, at)| *at).max().unwrap();
        let has = |session: &Vec<(u64, i64)>, number| session.iter().any(|(n, _)| *n == number);
        let mut found = Ends::new();
        for session in &sessions {
            let start = later(session);
            let mut candidates = vec![(start + SESSION_AGE, DaiLogonEndReason::Expired)];
            for &(number, time) in &ends {
                let owner = sessions
                    .iter()
                    .filter(|other| {
                        has(other, number)
                            && later(other) < time
                            && time - later(other) <= SESSION_AGE
                    })
                    .max_by_key(|other| later(other));
                if owner == Some(session) {
                    candidates.push((time, DaiLogonEndReason::Logoff));
                }
            }
            let starts = sessions.iter().flatten().copied();
            for (number, time) in starts.clone() {
                if time > start && has(session, number) {
                    candidates.push((time, DaiLogonEndReason::Reused));
                }
            }
            match system {
                DaiHostOsFamily::Windows => {
                    if let Some(boot) = last_boot.filter(|boot| *boot > start + 2 * MINUTE) {
                        candidates.push((boot, DaiLogonEndReason::Reboot));
                    }
                }
                DaiHostOsFamily::Linux => {
                    for (number, time) in starts.chain(ends.iter().copied()) {
                        if time > start && number / 100 != session[0].0 / 100 {
                            candidates.push((time, DaiLogonEndReason::Reboot));
                        }
                    }
                }
            }
            let end = candidates.into_iter().min();
            let end =
                end.filter(|(time, reason)| *reason != DaiLogonEndReason::Expired || *time <= now);
            for &(number, time) in session {
                found.insert((time, number), end);
            }
        }
        found
    }

    /// A small generator of the same numbers in every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, sides: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % sides
        }

        fn time(&mut self) -> i64 {
            // Near each other, and near 30 days apart.
            let day = [0, 0, 0, 29, 30, 30, 59, 60][usize::try_from(self.below(8)).unwrap()];
            let step = i64::try_from(self.below(12)).unwrap();
            let nanos = i64::try_from(self.below(3)).unwrap() - 1;
            day * DAY + step * (MINUTE + MINUTE / 2) + nanos
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for last in (1..items.len()).rev() {
                let other = usize::try_from(self.below(u64::try_from(last).unwrap() + 1)).unwrap();
                items.swap(last, other);
            }
        }

        /// Returns some records of an endpoint of `system`. Only two starts of one
        /// logon can be taken for that, whatever the order.
        fn records(&mut self, system: DaiHostOsFamily) -> Vec<Record> {
            let mut records = Vec::new();
            let mut starts: Vec<(u64, i64)> = Vec::new();
            for _ in 0..=self.below(4) {
                let time = self.time();
                let near = |(_, start): &(u64, i64)| (start - time).abs() <= 3 * MINUTE;
                let (number, second) = match system {
                    DaiHostOsFamily::Windows => (self.below(3), self.below(3)),
                    DaiHostOsFamily::Linux => (100 * self.below(3) + self.below(2), 0),
                };
                let pair = system == DaiHostOsFamily::Windows && number != second;
                let same = |start: &(u64, i64)| {
                    near(start) && (start.0 == number || (pair && start.0 == second))
                };
                if starts.iter().any(same) {
                    continue;
                }
                starts.push((number, time));
                let linked = pair.then_some(second);
                records.push(Record::Start {
                    number,
                    linked,
                    time,
                });
                if pair && self.below(3) > 0 {
                    let gap = [0, 1, MINUTE / 2, MINUTE, MINUTE + 1];
                    let time = time + gap[usize::try_from(self.below(5)).unwrap()];
                    starts.push((second, time));
                    records.push(Record::Start {
                        number: second,
                        linked: Some(number),
                        time,
                    });
                }
            }
            for _ in 0..self.below(5) {
                let number = match starts.first() {
                    Some(_) if self.below(4) > 0 => {
                        let sides = u64::try_from(starts.len()).unwrap();
                        starts[usize::try_from(self.below(sides)).unwrap()].0
                    }
                    _ => 201,
                };
                let time = self.time();
                records.push(Record::End { number, time });
            }
            if system == DaiHostOsFamily::Windows && self.below(2) == 0 {
                records.push(Record::LastBoot(self.time()));
            }
            records
        }
    }

    #[test]
    fn every_order_gives_the_ends_the_rules_give() {
        const NOW: i64 = 70 * DAY;
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
        for case in 0..6_000 {
            let system = if case % 2 == 0 {
                DaiHostOsFamily::Windows
            } else {
                DaiHostOsFamily::Linux
            };
            let mut records = dice.records(system);
            let expected = by_the_rules(system, &records, NOW);
            for order in 0..6 {
                let mut endpoint = Endpoint::new(system);
                let mut rest = records.as_slice();
                while !rest.is_empty() {
                    // One at a time, or several in one application.
                    let taken = if order % 2 == 0 {
                        1
                    } else {
                        1 + usize::try_from(dice.below(3)).unwrap()
                    };
                    let (now, later) = rest.split_at(taken.min(rest.len()));
                    endpoint.apply(now);
                    rest = later;
                }
                assert_eq!(endpoint.ends(NOW), expected, "{case} {records:#?}");
                // The same records again change nothing but the `end`s, which
                // are other observations of the same content.
                let again: Vec<Record> = records
                    .iter()
                    .copied()
                    .filter(|record| !matches!(record, Record::End { .. }))
                    .collect();
                endpoint.apply(&again);
                assert_eq!(endpoint.ends(NOW), expected, "{case} again {records:#?}");
                dice.shuffle(&mut records);
            }
        }
    }

    #[test]
    fn an_end_is_kept_when_what_gave_it_is_read_no_longer() {
        let start = |time| Record::Start {
            number: 1,
            linked: None,
            time,
        };
        let mut endpoint = Endpoint::new(DaiHostOsFamily::Windows);
        endpoint.apply(&[start(0), start(20 * DAY)]);
        // Neither of the first two is near the third, but the second is read for
        // the fourth without what follows it.
        endpoint.apply(&[start(45 * DAY)]);
        endpoint.apply(&[start(-5 * DAY)]);
        let reused = |time| Some((time, DaiLogonEndReason::Reused));
        assert_eq!(
            endpoint.ends(50 * DAY),
            Ends::from([
                ((-5 * DAY, 1), reused(0)),
                ((0, 1), reused(20 * DAY)),
                ((20 * DAY, 1), reused(45 * DAY)),
                ((45 * DAY, 1), None),
            ])
        );
    }
}
