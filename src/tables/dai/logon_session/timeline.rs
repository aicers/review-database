//! When the sessions of one endpoint end, decided in memory.
//!
//! [`Timeline::settle`] gives each session the earliest end the rules allow (see
//! the parent module) from the sessions, the `end`s that count and the last boot
//! of the endpoint, whatever order they became known in. What it is not given,
//! because it was not read, it does not decide anew: a session keeps the end it
//! has unless an earlier one is found, or its starts changed.
//!
//! [`Timeline::add_start`] decides which two starts are one logon, from all
//! starts that can be concerned and not from the sessions made of them before. So
//! a start that arrives late can give a session another second start, or part its
//! two.

use std::collections::{BTreeSet, HashMap};

use anyhow::Result;
use review_protocol::types::{DaiHostOsFamily, DaiHostSession};
use uuid::Uuid;

use super::{
    super::{
        hash::session_hash,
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
        let second = self.row.second.as_ref();
        let second = second.map(|second| (second.number, second.start));
        [(self.row.number, self.start)].into_iter().chain(second)
    }

    /// Returns each start of the session, which is at `position`.
    fn starts(&self, position: usize) -> impl Iterator<Item = Start> {
        let row = &self.row;
        let first = SessionRow {
            second: None,
            end: None,
            ..row.clone()
        };
        let second = row.second.clone().map(|second| Start {
            time: second.start,
            row: SessionRow {
                account: second.account,
                system: row.system,
                way: second.way,
                number: second.number,
                linked: Some(row.number),
                second: None,
                remote_ip: second.remote_ip,
                remote_subject: second.remote_subject,
                counted_on: None,
                end: None,
            },
            session: Some(position),
            is_counted: false,
        });
        let first = Start {
            time: self.start,
            row: first,
            session: Some(position),
            is_counted: true,
        };
        [first].into_iter().chain(second)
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

/// A start, as the session it would make alone.
struct Start {
    time: i64,
    row: SessionRow,
    /// The position of the session it is of, unless it is new.
    session: Option<usize>,
    /// Whether its session has its key and was counted for it.
    is_counted: bool,
}

impl Start {
    /// Returns what orders the starts of an endpoint. The numbers of a system
    /// have an order only for those at the same time.
    fn order(&self) -> (i64, u128, u64) {
        let (high, low) = match self.row.number {
            DaiHostSession::Windows { logon_id } => (0, logon_id),
            DaiHostSession::Linux { boot_id, pid } => (boot_id.as_u128(), u64::from(pid)),
        };
        (self.time, high, low)
    }

    /// Returns whether the two starts are one logon, if neither is with another.
    fn is_one_logon_with(&self, other: &Self) -> bool {
        self.row.linked == Some(other.row.number)
            && other.row.linked == Some(self.row.number)
            && self.time.abs_diff(other.time) <= PAIR_GAP
    }
}

/// The starts of one session: the earlier, and the later if it has two.
type Group = (Start, Option<Start>);

/// Returns the sessions that `starts`, which are in order, make: each start
/// joins the latest one before it that is one logon with it and has no other.
fn grouped(starts: Vec<Start>) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for start in starts {
        let earlier = groups
            .iter_mut()
            .rev()
            .find(|(first, second)| second.is_none() && first.is_one_logon_with(&start));
        match earlier {
            Some((_, second)) => *second = Some(start),
            None => groups.push((start, None)),
        }
    }
    groups
}

/// The changes a start makes to what is counted: one logon for each session, by
/// the start in its key. Each is the time of that start with its session, which
/// has no second one here.
#[derive(Debug, Default)]
pub(in super::super) struct Recount {
    /// Those no longer counted.
    pub(in super::super) removed: Vec<(i64, SessionRow)>,
    /// Those to be counted.
    pub(in super::super) added: Vec<(i64, SessionRow)>,
}

/// What is known of an `end` before the sessions are settled.
#[derive(Clone, Debug)]
pub(super) enum EndState {
    /// It is being applied.
    Unapplied(ObservationRow),
    /// It waits.
    Waiting(ObservationRow),
    /// It closes the session of this position, or one whose starts changed since.
    /// Its observation may be deleted.
    Closing(Option<usize>),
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
    /// The start, the hash and the stored row of each stored session that is one
    /// no longer.
    pub(super) removed: Vec<(i64, IdHash, SessionRow)>,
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
                state: EndState::Closing(Some(position)),
            }));
        }
        self.sessions.push(Session {
            start,
            hash,
            stored: Some(row.clone()),
            row,
        });
    }

    /// Returns whether a session has the start of `number` at `time`.
    pub(super) fn has_start(&self, number: DaiHostSession, time: i64) -> bool {
        self.sessions
            .iter()
            .any(|session| session.numbers().any(|held| held == (number, time)))
    }

    /// Adds the start at `time` that no session has, given as `row`, the session
    /// it would make alone, and returns what that changes in the counts.
    ///
    /// Which starts are one logon is decided anew for all those it can concern, as
    /// if they had become known in the order of their times ([`grouped`]). So it
    /// is the same in whatever order they did. A session keeps the start in its
    /// key if it can. A start that takes the place of another in the counts is
    /// counted on the device that one was.
    pub(super) fn add_start(&mut self, time: i64, row: SessionRow) -> Result<Recount> {
        let device = row.counted_on;
        let (changed, groups) = self.changed_groups(Start {
            time,
            row,
            session: None,
            is_counted: false,
        });

        let mut recount = Recount::default();
        let mut kept = Vec::with_capacity(groups.len());
        for (first, second) in groups {
            let (key, other) = match second {
                None => (first, None),
                // The one that is counted, else the one known first.
                Some(second)
                    if (second.is_counted, second.session.is_some())
                        > (first.is_counted, first.session.is_some()) =>
                {
                    (second, Some(first))
                }
                Some(second) => (first, Some(second)),
            };
            if let Some(other) = &other
                && other.is_counted
            {
                recount.removed.push((other.time, other.row.clone()));
            }
            kept.push((key, other));
        }
        let mut counted_on = recount.removed.iter().map(|(_, row)| row.counted_on);

        let mut made = Vec::with_capacity(kept.len());
        for (key, other) in kept {
            let old = key.session.filter(|_| key.is_counted);
            let old = old.and_then(|position| self.sessions.get(position));
            let mut session = Session {
                start: key.time,
                hash: session_hash(&key.row.number)?,
                stored: old.and_then(|old| old.stored.clone()),
                row: key.row,
            };
            if !key.is_counted {
                session.row.counted_on = counted_on.next().unwrap_or(device);
                recount.added.push((session.start, session.row.clone()));
            }
            session.row.second = other.map(|other| SecondStart {
                number: other.row.number,
                start: other.time,
                account: other.row.account,
                way: other.row.way,
                remote_ip: other.row.remote_ip,
                remote_subject: other.row.remote_subject,
            });
            session.row.end = self.inherited_end(&session, &changed);
            made.push(session);
        }
        self.replace(&changed, made);
        Ok(recount)
    }

    /// Returns the positions of the sessions whose starts change by `new`, and
    /// the starts of each session that takes their place.
    fn changed_groups(&self, new: Start) -> (BTreeSet<usize>, Vec<Group>) {
        let Some(linked) = new.row.linked else {
            return (BTreeSet::new(), vec![(new, None)]);
        };
        let numbers = (new.row.number, linked);
        let order = new.order();
        let mut starts: Vec<Start> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, session)| {
                let number = session.row.number;
                let is_between = |other| (number, other) == numbers || (other, number) == numbers;
                session.row.linked.is_some_and(is_between)
            })
            .flat_map(|(position, session)| session.starts(position))
            .chain([new])
            .collect();
        starts.sort_unstable_by_key(Start::order);
        // A start changes nothing beyond a gap in which none can be one logon.
        let mut near: Vec<Start> = Vec::new();
        for start in starts {
            if near
                .last()
                .is_some_and(|last| last.time.abs_diff(start.time) > PAIR_GAP)
            {
                if near.last().is_some_and(|last| last.order() >= order) {
                    break;
                }
                near.clear();
            }
            near.push(start);
        }

        let mut groups = grouped(near);
        groups.retain(|(first, second)| {
            let Some(session) = first.session.and_then(|at| self.sessions.get(at)) else {
                return true;
            };
            match second {
                Some(second) => second.session != first.session,
                None => session.row.second.is_some(),
            }
        });
        let changed = groups
            .iter()
            .flat_map(|(first, second)| [Some(first), second.as_ref()])
            .flatten()
            .filter_map(|start| start.session)
            .collect();
        (changed, groups)
    }

    /// Returns the end that is known for `session` by what those at the positions
    /// `changed`, whose starts it takes, ended by.
    ///
    /// A reboot ended all sessions before it. The reuse of a number may have been
    /// that of the number of a start it has not.
    fn inherited_end(&self, session: &Session, changed: &BTreeSet<usize>) -> Option<EndRow> {
        changed
            .iter()
            .filter_map(|&position| self.sessions.get(position))
            .filter_map(|old| {
                let end = old.row.end.as_ref()?;
                let is_known = match end.reason {
                    DaiLogonEndReason::Reboot => true,
                    DaiLogonEndReason::Reused => old
                        .numbers()
                        .all(|start| session.numbers().any(|held| held == start)),
                    DaiLogonEndReason::Logoff | DaiLogonEndReason::Expired => false,
                };
                (is_known && session.can_end_by(end.reason, end.time))
                    .then_some((end.time, end.reason))
            })
            .min()
            .map(|(time, reason)| EndRow::new(time, reason, Vec::new()))
    }

    /// Puts `made` in the place of the sessions at the positions `changed`.
    fn replace(&mut self, changed: &BTreeSet<usize>, made: Vec<Session>) {
        if !changed.is_empty() {
            let mut positions = Vec::with_capacity(self.sessions.len());
            let mut left = Vec::with_capacity(self.sessions.len());
            for (position, session) in std::mem::take(&mut self.sessions).into_iter().enumerate() {
                if !changed.contains(&position) {
                    positions.push(Some(left.len()));
                    left.push(session);
                    continue;
                }
                positions.push(None);
                let is_kept = made
                    .iter()
                    .any(|new| (new.start, new.hash) == (session.start, session.hash));
                if let Some(stored) = session.stored
                    && !is_kept
                {
                    self.removed.push((session.start, session.hash, stored));
                }
            }
            self.sessions = left;
            for end in &mut self.ends {
                if let EndState::Closing(session) = &mut end.state {
                    *session = session.and_then(|at| positions.get(at).copied().flatten());
                }
            }
        }
        self.sessions.extend(made);
    }

    /// Gives every session its end and returns, for each of `ends`, whether it
    /// closes one.
    pub(super) fn settle(&mut self) -> Vec<bool> {
        let mut decisions = vec![Decision::default(); self.sessions.len()];
        // Of two sessions with one later start, the one whose own start with the
        // number is later is the latest.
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
            EndState::Closing(session) => session.or(Some(owner)),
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
/// the start of the number itself and the position of its session.
struct Starts(HashMap<DaiHostSession, Vec<(i64, i64, usize)>>);

impl Starts {
    /// Returns those that `time` gives of a session and of the start of one of
    /// its numbers.
    fn of(sessions: &[Session], time: impl Fn(&Session, i64) -> i64) -> Self {
        let mut starts: HashMap<_, Vec<_>> = HashMap::new();
        for (position, session) in sessions.iter().enumerate() {
            for (number, start) in session.numbers() {
                let of_number = starts.entry(number).or_default();
                of_number.push((time(session, start), start, position));
            }
        }
        for of_number in starts.values_mut() {
            of_number.sort_unstable();
        }
        Self(starts)
    }

    fn last_before(&self, number: DaiHostSession, time: i64) -> Option<(i64, usize)> {
        let starts = self.0.get(&number)?;
        let before = starts.partition_point(|(start, ..)| *start < time);
        let (start, _, position) = starts.get(before.checked_sub(1)?)?;
        Some((*start, *position))
    }

    fn first_after(&self, number: DaiHostSession, time: i64) -> Option<i64> {
        let starts = self.0.get(&number)?;
        let after = starts.partition_point(|(start, ..)| *start <= time);
        starts.get(after).map(|(start, ..)| *start)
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
    use std::collections::{BTreeMap, BTreeSet};

    use review_protocol::types::{
        DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservationBody, HostAccountName,
    };

    use super::{super::READ_AGE, *};

    const DAY: i64 = 24 * 60 * MINUTE;
    /// Each session, given by the time and number of its starts, with what it is
    /// expected to end by.
    type Ends = BTreeMap<BTreeSet<(i64, u64)>, Option<(i64, DaiLogonEndReason)>>;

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
        /// The start, the number and the account of each logon counted.
        counted: Vec<(i64, DaiHostSession, Uuid)>,
    }

    impl Endpoint {
        fn new(system: DaiHostOsFamily) -> Self {
            Self {
                system,
                sessions: BTreeMap::new(),
                waiting: Vec::new(),
                last_boot: None,
                applied: 0,
                counted: Vec::new(),
            }
        }

        /// Returns the session of a start, with an account of its own.
        fn row(&self, number: u64, linked: Option<u64>, time: i64) -> SessionRow {
            let linked = linked.map(|linked| number_of(self.system, linked));
            SessionRow {
                account: Uuid::from_u64_pair(number, time.cast_unsigned()),
                system: self.system,
                way: DaiHostLogonWay::Console,
                number: number_of(self.system, number),
                linked,
                second: None,
                remote_ip: None,
                remote_subject: None,
                counted_on: None,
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
                        let row = self.row(number, linked, time);
                        if timeline.has_start(row.number, time) {
                            continue;
                        }
                        let recount = timeline.add_start(time, row).unwrap();
                        // No fewer are counted after it.
                        assert!((0..=1).contains(
                            &(recount.added.len().cast_signed()
                                - recount.removed.len().cast_signed())
                        ));
                        for (time, row) in recount.removed {
                            let removed = (time, row.number, row.account);
                            let at = self.counted.iter().position(|held| *held == removed);
                            self.counted.remove(at.expect("a counted logon"));
                        }
                        let added = recount.added.into_iter();
                        self.counted
                            .extend(added.map(|(time, row)| (time, row.number, row.account)));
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
            for (start, hash, row) in timeline.removed {
                assert_eq!(self.sessions.remove(&(start, hash)), Some(row));
            }
            for session in timeline.sessions {
                self.sessions
                    .insert((session.start, session.hash), session.row);
            }
            self.assert_counted();
        }

        /// Asserts that each session is counted once, by the start in its key, and
        /// that every start has kept what its observation told.
        fn assert_counted(&self) {
            let mut counted = self.counted.clone();
            counted.sort_unstable_by_key(|(start, _, account)| (*start, *account));
            let mut sessions: Vec<_> = self
                .sessions
                .iter()
                .map(|((start, _), row)| (*start, row.number, row.account))
                .collect();
            sessions.sort_unstable_by_key(|(start, _, account)| (*start, *account));
            assert_eq!(counted, sessions);
            for ((start, _), row) in &self.sessions {
                let second = row.second.as_ref();
                let second = second.map(|second| (second.start, second.number, second.account));
                for (start, number, account) in [(*start, row.number, row.account)]
                    .into_iter()
                    .chain(second)
                {
                    let own = Uuid::from_u64_pair(plain(number), start.cast_unsigned());
                    assert_eq!(account, own);
                }
            }
        }

        /// Returns the sessions with their ends.
        fn ends(&self, now: i64) -> Ends {
            let mut ends = Ends::new();
            for (&(start, _), row) in &self.sessions {
                let second = row.second.as_ref();
                let second = second.map(|second| (second.start, plain(second.number)));
                let starts = [(start, plain(row.number))].into_iter().chain(second);
                ends.insert(starts.collect(), row.end_at(start, now));
            }
            ends
        }
    }

    /// Returns what the rules say of `records`, each taken literally, as of `now`.
    fn by_the_rules(system: DaiHostOsFamily, records: &[Record], now: i64) -> Ends {
        let mut starts = Vec::new();
        let mut ends = Vec::new();
        let mut last_boot = None;
        for record in records {
            match *record {
                Record::Start {
                    number,
                    linked,
                    time,
                } => starts.push((time, number, linked)),
                Record::End { number, time } => ends.push((number, time)),
                Record::LastBoot(time) => last_boot = Some(time),
            }
        }
        // As if they had arrived in the order of their times.
        starts.sort_unstable();
        let mut sessions: Vec<Vec<(u64, i64)>> = Vec::new();
        let mut open: Vec<(u64, u64, i64, usize)> = Vec::new();
        for (time, number, linked) in starts {
            let other = open.iter().rposition(|&(first, names, start, _)| {
                linked == Some(first) && names == number && time - start <= MINUTE
            });
            if let Some(other) = other {
                let (_, _, _, session) = open.remove(other);
                sessions[session].push((number, time));
                continue;
            }
            if let Some(linked) = linked {
                open.push((number, linked, time, sessions.len()));
            }
            sessions.push(vec![(number, time)]);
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
                    .max_by_key(|other| {
                        let own = other.iter().filter(|(n, _)| *n == number);
                        (later(other), own.map(|(_, at)| *at).max())
                    });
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
            let starts = session.iter().map(|&(number, time)| (time, number));
            found.insert(starts.collect(), end);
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

        /// Returns some records of an endpoint of `system`, of which several starts
        /// can be one logon with the same one.
        fn records(&mut self, system: DaiHostOsFamily) -> Vec<Record> {
            let mut records = Vec::new();
            let mut starts: Vec<(u64, i64)> = Vec::new();
            let mut add = |number, linked, time| {
                if !starts.contains(&(number, time)) {
                    starts.push((number, time));
                    records.push(Record::Start {
                        number,
                        linked,
                        time,
                    });
                }
            };
            for _ in 0..=self.below(4) {
                let mut time = self.time();
                let (number, second) = match system {
                    DaiHostOsFamily::Windows => (self.below(3), self.below(3)),
                    DaiHostOsFamily::Linux => (100 * self.below(3) + self.below(2), 0),
                };
                if system == DaiHostOsFamily::Linux || number == second {
                    add(number, None, time);
                    continue;
                }
                add(number, Some(second), time);
                // Often the second start, and at times a chain of them.
                let more = [0, 1, 1, 1, 3, 5][usize::try_from(self.below(6)).unwrap()];
                for at in 0..more {
                    let gap = [0, 1, MINUTE / 3, MINUTE / 2, MINUTE, MINUTE + 1];
                    time += gap[usize::try_from(self.below(6)).unwrap()];
                    if (at % 2 == 0) == (self.below(8) > 0) {
                        add(second, Some(number), time);
                    } else {
                        add(number, Some(second), time);
                    }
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
                ([(-5 * DAY, 1)].into(), reused(0)),
                ([(0, 1)].into(), reused(20 * DAY)),
                ([(20 * DAY, 1)].into(), reused(45 * DAY)),
                ([(45 * DAY, 1)].into(), None),
            ])
        );
    }

    /// Returns every order of `records`.
    fn orders(records: &[Record]) -> Vec<Vec<Record>> {
        let Some((first, rest)) = records.split_first() else {
            return vec![Vec::new()];
        };
        orders(rest)
            .into_iter()
            .flat_map(|order| {
                (0..=order.len()).map(move |at| {
                    let mut order = order.clone();
                    order.insert(at, *first);
                    order
                })
            })
            .collect()
    }

    #[test]
    fn a_chain_of_linked_starts_is_the_same_sessions_in_every_order() {
        const S: i64 = MINUTE / 60;
        let (x, y) = (1, 2);
        let start = |number, time| Record::Start {
            number,
            linked: Some(x + y - number),
            time,
        };
        let end = |number, time| Record::End { number, time };
        let chain = [
            start(x, 0),
            start(y, 50 * S),
            start(x, 100 * S),
            start(y, 150 * S),
        ];
        let logoff = |time| Some((time, DaiLogonEndReason::Logoff));
        let reused = |time| Some((time, DaiLogonEndReason::Reused));
        for (more, expected) in [
            (vec![], [reused(100 * S), None]),
            (vec![end(x, 200 * S)], [reused(100 * S), logoff(200 * S)]),
            (
                vec![end(y, 60 * S), end(y, 200 * S)],
                [logoff(60 * S), logoff(200 * S)],
            ),
        ] {
            let expected = Ends::from([
                ([(0, x), (50 * S, y)].into(), expected[0]),
                ([(100 * S, x), (150 * S, y)].into(), expected[1]),
            ]);
            let records = [&chain[..], &more].concat();
            for order in orders(&records) {
                for size in [1, 2, records.len()] {
                    let mut endpoint = Endpoint::new(DaiHostOsFamily::Windows);
                    for records in order.chunks(size) {
                        endpoint.apply(records);
                    }
                    assert_eq!(endpoint.ends(DAY), expected, "{size} {order:#?}");
                }
            }
        }
        // Five starts are two sessions and a third one.
        let records = [&chain[..], &[start(x, 200 * S)]].concat();
        for order in orders(&records) {
            let mut endpoint = Endpoint::new(DaiHostOsFamily::Windows);
            for record in order {
                endpoint.apply(&[record]);
            }
            let lengths: Vec<_> = endpoint.ends(DAY).into_keys().map(|s| s.len()).collect();
            assert_eq!(lengths, [2, 2, 1]);
        }
    }

    #[test]
    fn a_reboot_known_of_two_starts_is_known_of_each_when_they_part() {
        let start = |number, linked, time| Record::Start {
            number,
            linked: Some(linked),
            time,
        };
        let boot = 10 * MINUTE;
        let mut endpoint = Endpoint::new(DaiHostOsFamily::Windows);
        endpoint.apply(&[start(2, 1, MINUTE / 2), start(1, 2, MINUTE)]);
        endpoint.apply(&[Record::LastBoot(boot)]);
        // The table is usable no longer when the start that parts them arrives.
        endpoint.last_boot = None;
        endpoint.apply(&[start(1, 2, 0)]);
        let reboot = Some((boot, DaiLogonEndReason::Reboot));
        assert_eq!(
            endpoint.ends(DAY),
            Ends::from([
                (
                    [(0, 1), (MINUTE / 2, 2)].into(),
                    Some((MINUTE, DaiLogonEndReason::Reused))
                ),
                ([(MINUTE, 1)].into(), reboot),
            ])
        );
    }
}
