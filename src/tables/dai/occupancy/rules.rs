//! The rules that divide the time of one IP address among devices: rules 3 to
//! 7 of "Which device used an IP when" in the module documentation of `dai`,
//! and the arithmetic of times and days they need.
//!
//! Nothing here reads the database. A *claim* is a binding cut to a period in
//! which its site was the policy's, or a piece of the time of a fixed IP. The
//! claims of an address follow one another without a gap: each has the time from
//! the *border* to the claim before it to the border to the next one.

use uuid::Uuid;

use super::super::{cursor::DAY, device::BindingRow};

/// A range of times, its end excluded.
pub(super) type Range = (i64, i64);

/// The days of a call: 24 hours each, cut at the start of the asked window.
///
/// A day is given by its number, that of the window's first day being 0. Its
/// arithmetic is in `i128`, so that no time overflows it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Days {
    origin: i64,
}

impl Days {
    pub(super) fn new(origin: i64) -> Self {
        Self { origin }
    }

    /// Returns the day `time` is in.
    pub(super) fn of(self, time: i64) -> i128 {
        (i128::from(time) - i128::from(self.origin)).div_euclid(i128::from(DAY))
    }

    /// Returns the start of `day`, or the nearest time there is.
    pub(super) fn start(self, day: i128) -> i64 {
        let start = day * i128::from(DAY) + i128::from(self.origin);
        i64::try_from(start).unwrap_or(if start < 0 { i64::MIN } else { i64::MAX })
    }

    /// Returns the last day of a range from `start` to `end`: an end exactly on
    /// a day boundary belongs to the day before it, but never to a day before
    /// that of the start.
    pub(super) fn last(self, start: i64, end: i64) -> i128 {
        self.of(if end > start {
            end.saturating_sub(1)
        } else {
            start
        })
    }
}

/// The end of the lease of a claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lease {
    end: i64,
    /// Whether the cut to the period moved the end, so that the lease did not
    /// end then.
    is_cut: bool,
}

/// A binding as a period cuts it, or a piece of the time of a fixed IP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Claim {
    pub(super) start: i64,
    /// The effective end.
    pub(super) end: i64,
    /// The current device.
    pub(super) device: Uuid,
    pub(super) shared_adapter: bool,
    /// Whether `end` was observed: stored, no estimate, and not made by the cut.
    is_observed: bool,
    /// The latest time of strong evidence.
    last_strong: i64,
    lease: Option<Lease>,
}

impl Claim {
    /// Returns the binding `row` of the current device `device`, which starts at
    /// `start`, as `period` cuts it, or `None` if no part of it is in there.
    pub(super) fn of_binding(
        start: i64,
        row: &BindingRow,
        device: Uuid,
        period: Range,
    ) -> Option<Self> {
        let (from, to) = period;
        let end = row.effective_end();
        if start >= to || (start < from && end <= from) {
            return None;
        }
        let cut = |time: i64| time.clamp(from, to);
        let start = cut(start);
        Some(Self {
            start,
            end: cut(end).max(start),
            device,
            shared_adapter: row.shared_mac,
            is_observed: row.end == Some(end) && !row.end_estimated && end <= to,
            last_strong: cut(row.last_strong).max(start),
            lease: row.lease_end.map(|end| Lease {
                end: cut(end),
                is_cut: cut(end) != end,
            }),
        })
    }

    /// Returns a claim of `device` that is certain for its whole length.
    pub(super) fn certain((start, end): Range, device: Uuid, shared_adapter: bool) -> Self {
        Self {
            start,
            end,
            device,
            shared_adapter,
            is_observed: false,
            last_strong: end,
            lease: None,
        }
    }

    /// Returns the end of the certain time (rule 3), and whether the lease
    /// ended it. `next` is the start of the next claim, if there is one.
    fn certain_end_by(&self, next: Option<i64>) -> (i64, bool) {
        if self.is_observed && next.is_none_or(|next| next > self.end) {
            return (self.end, false);
        }
        let limit = next.map_or(self.end, |next| next.min(self.end));
        let (end, is_by_lease) = match self.lease {
            Some(lease) if lease.end > self.last_strong => (lease.end, !lease.is_cut),
            _ => (self.last_strong, false),
        };
        if end > limit {
            (limit, false)
        } else {
            (end, is_by_lease)
        }
    }

    /// Returns the end of the certain time, given the start of the next claim.
    pub(super) fn certain_end(&self, next: Option<i64>) -> i64 {
        self.certain_end_by(next).0
    }

    /// Returns the time from which on the address is that of `next`, the claim
    /// after this one, which has it until then (rules 4 and 5).
    pub(super) fn border(&self, next: &Self, days: Days) -> i64 {
        if self.device == next.device {
            return next.start;
        }
        let (end, is_by_lease) = self.certain_end_by(Some(next.start));
        let day = days.last(self.start, end);
        let day_start = days.start(day);
        if days.of(next.start) != day {
            return days.start(day + 1).min(next.start);
        }
        // The midpoint of the last evidence and the lease end is before the day.
        let was_gone = i128::from(self.last_strong) + i128::from(end) < 2 * i128::from(day_start);
        if is_by_lease && was_gone {
            day_start.max(self.start)
        } else {
            end
        }
    }

    /// Returns the end of the time of this claim if there is none after it (rule
    /// 7).
    pub(super) fn last_border(&self, days: Days) -> i64 {
        days.start(days.last(self.start, self.end) + 1)
    }
}

/// Returns the part of `range` within `limits`, or `None` if there is none.
pub(super) fn clip(range: Range, limits: Range) -> Option<Range> {
    let clipped = (range.0.max(limits.0), range.1.min(limits.1));
    (clipped.0 < clipped.1).then_some(clipped)
}

/// Returns what is left of `ranges`, which are in order and apart, without
/// `taken`, which are in any order.
pub(super) fn without(ranges: Vec<Range>, taken: &[Range]) -> Vec<Range> {
    let mut left = ranges;
    for &(from, to) in taken {
        left = left
            .into_iter()
            .flat_map(|(start, end)| {
                // What is left before the taken range, and after it.
                [(start, end.min(from)), (start.max(to), end)]
            })
            .filter(|(start, end)| start < end)
            .collect();
    }
    left
}
