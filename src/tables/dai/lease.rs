//! The `DHCPv6` leases of an address, and what is stored of whose they are.
//!
//! A *Reply* is an O31 Reply for an address with a positive valid lifetime, and its
//! *client* is its DUID with its IAID. A *lease* is a run of Replies of one client at
//! one (customer, site, IP). [`leases`] is the one function that tells the leases of
//! an address apart. It goes by the stored evidence alone, so that they do not depend
//! on what became of a binding: a switch, an exclusion or an address declared shared
//! ends the binding of a lease and not the lease.
//!
//! The device of a lease is decided once, by the first of three *steps* that gives
//! one: the MAC in the DUID, the endpoint the DUID was linked to (see `duid_link`),
//! and neighbor discovery. Each Reply stores the step its device was decided by
//! ([`ReplyRow`]), and later ones take it over. `apply::lease` has the rules. A
//! Reply without a step is *empty*, and binds nothing. Whatever uses a Reply asks
//! for its [`Decision`] and goes by that alone.
//!
//! A Reply also stores the inactivity time a binding it starts has. What a setting
//! was when a Reply was applied would otherwise be lost, and with it when its lease
//! ended.

use review_protocol::types::{DaiDhcpv6Msg, DaiObservationBody};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    device::{EvidenceRow, OrderKey},
    mac_choice::MacChoice,
};

// ---- What is stored ----

/// What the evidence row of a Reply stores of its lease.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ReplyRow {
    /// The inactivity time, in nanoseconds, of a binding the Reply starts, from its
    /// valid lifetime and the settings it was first applied with.
    pub(crate) inactivity: i64,
    /// How its device was decided; `None` if nothing gave one.
    pub(crate) step: Option<LeaseStep>,
}

/// How the device of a Reply was decided.
///
/// It is stored by position: a step is added at the end only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) enum LeaseStep {
    /// Step 1: it is the device of the MAC in the DUID, by the `choice` of the row.
    Mac,
    /// Step 2: it is the device of the `duid_endpoint` of the row.
    Duid,
    /// Step 3: it is the device neighbor discovery showed.
    Ndp(NdpStep),
}

/// The O37 that decided the device of a Reply.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct NdpStep {
    pub(crate) mac: [u8; 6],
    /// Whose the O37 was, for a MAC several devices share.
    pub(crate) choice: MacChoice,
    /// The start of the slot of the O37.
    pub(crate) slot_start: i64,
    /// When the O37 was first seen: the first exclusion of the MAC from then on ends
    /// the decision. The start of the slot does not tell whether an exclusion of the
    /// same slot was before the O37.
    pub(crate) seen: i64,
}

/// Whose a Reply is, by the fields of the step it was decided by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    /// Of the device of the MAC in the DUID, by this result.
    Mac(Option<MacChoice>),
    /// Of the device of this endpoint.
    Endpoint(Uuid),
    /// Of the device this O37 showed.
    Ndp(NdpStep),
}

impl EvidenceRow {
    /// Returns whose the Reply is, or `None` if the row is none or an empty one.
    pub(crate) fn decision(&self) -> Option<Decision> {
        match self.reply?.step? {
            LeaseStep::Mac => Some(Decision::Mac(self.choice)),
            LeaseStep::Duid => self.duid_endpoint.map(Decision::Endpoint),
            LeaseStep::Ndp(ndp) => Some(Decision::Ndp(ndp)),
        }
    }

    /// Stores with the Reply that it is whose `decision` says. The result for the MAC
    /// in the DUID stays as it is unless that decided.
    pub(crate) fn decide(&mut self, decision: Option<Decision>) {
        let (step, endpoint) = match decision {
            None => (None, None),
            Some(Decision::Mac(_)) => (Some(LeaseStep::Mac), None),
            Some(Decision::Endpoint(endpoint)) => (Some(LeaseStep::Duid), Some(endpoint)),
            Some(Decision::Ndp(ndp)) => (Some(LeaseStep::Ndp(ndp)), None),
        };
        self.duid_endpoint = endpoint;
        if let Some(Decision::Mac(choice)) = decision {
            self.choice = choice;
        }
        if let Some(reply) = &mut self.reply {
            reply.step = step;
        }
    }

    /// Returns the O37 that decided the device of the Reply, if one did.
    pub(crate) fn ndp_step(&self) -> Option<&NdpStep> {
        match &self.reply {
            Some(ReplyRow {
                step: Some(LeaseStep::Ndp(ndp)),
                ..
            }) => Some(ndp),
            _ => None,
        }
    }
}

// ---- The leases ----

/// What an O31 record of an address does to the lease of its client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeaseRecord {
    /// A Reply with a positive valid lifetime gives or renews it.
    Given,
    /// A Release, a Decline or a Reply with a zero lifetime ends it.
    Ended,
}

/// A client: the DUID and the IAID.
pub(crate) type Client<'b> = (&'b [u8], u32);

impl LeaseRecord {
    /// Returns what `body` does and to the lease of which client, or `None` if it is
    /// no O31 record of an address.
    pub(crate) fn of(body: &DaiObservationBody) -> Option<(Self, Client<'_>)> {
        match body {
            DaiObservationBody::Dhcpv6Lease {
                msg,
                duid,
                iaid,
                prefix_len: None,
                valid_lifetime,
                ..
            } => {
                let given = *msg == DaiDhcpv6Msg::Reply && *valid_lifetime > 0;
                let record = if given { Self::Given } else { Self::Ended };
                Some((record, (duid, *iaid)))
            }
            _ => None,
        }
    }
}

/// A Reply of a lease.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LeaseReply<'e> {
    pub(crate) order: OrderKey,
    pub(crate) row: &'e EvidenceRow,
    /// The inactivity time of the binding of the lease then, or of the one it would
    /// have: that of the Reply it starts with.
    pub(crate) inactivity: i64,
}

impl LeaseReply<'_> {
    pub(crate) fn is_decided(&self) -> bool {
        self.row.decision().is_some()
    }
}

/// The run of the Replies of one client at an address.
#[derive(Clone, Debug)]
pub(crate) struct Lease<'e> {
    client: Client<'e>,
    /// Its Replies in order, at least one.
    pub(crate) replies: Vec<LeaseReply<'e>>,
    /// The time of its first Reply.
    pub(crate) start: i64,
    /// When it ended, or ends without another Reply; that time is not part of it.
    pub(crate) end: i64,
}

impl Lease<'_> {
    /// Returns whether `time` is during the lease.
    pub(crate) fn contains(&self, time: i64) -> bool {
        (self.start..self.end).contains(&time)
    }

    /// Returns whether the Reply with the order key `order` is one of the lease.
    pub(crate) fn has(&self, order: OrderKey) -> bool {
        self.replies.iter().any(|reply| reply.order == order)
    }

    /// Returns whether something seen from the first to the last time of `seen` was
    /// seen during the lease.
    pub(crate) fn overlaps(&self, (first, last): (i64, i64)) -> bool {
        first < self.end && self.start <= last
    }
}

/// Returns whether a binding of a lease goes on from a Reply with the step `last` to
/// one with the step `next`, given that it is of the same device: both are by the same
/// MAC of step 3, or neither is by step 3.
fn goes_on(last: LeaseStep, next: LeaseStep) -> bool {
    match (last, next) {
        (LeaseStep::Ndp(last), LeaseStep::Ndp(next)) => last.mac == next.mac,
        (LeaseStep::Ndp(_), _) | (_, LeaseStep::Ndp(_)) => false,
        _ => true,
    }
}

/// Returns the leases of an address in order, given `records`, evidence rows of it in
/// the order they are applied in, all others than O31 records left out or not.
///
/// A lease starts with a Reply of a client that has none, and ends at the first of
///
/// - the inactivity time without a Reply, that of the binding of the lease or, while
///   it has none, of the one it would have. If the binding of the lease before goes on
///   in it, being of the same device by step 1 or 2, it is that of its own first Reply:
///   the rows do not tell the device;
/// - a Release, a Decline or a Reply with a zero lifetime of the same client;
/// - a Reply of another client. One with a zero lifetime does nothing.
///
/// So no two leases of an address overlap.
pub(crate) fn leases<'e>(
    records: impl IntoIterator<Item = (OrderKey, &'e EvidenceRow)>,
) -> Vec<Lease<'e>> {
    let mut ended: Vec<Lease<'e>> = Vec::new();
    let mut open: Option<Lease<'e>> = None;
    for (order, row) in records {
        if row.exclusion_end.is_some() {
            continue;
        }
        let Some((record, client)) = LeaseRecord::of(&row.body) else {
            continue;
        };
        let goes_on_with = open
            .as_ref()
            .is_some_and(|lease| lease.client == client && order.time < lease.end);
        match (record, row.reply) {
            (LeaseRecord::Given, Some(reply)) => {
                if !goes_on_with && let Some(mut lease) = open.take() {
                    lease.end = lease.end.min(order.time);
                    ended.push(lease);
                }
                let lease = open.get_or_insert_with(|| Lease {
                    client,
                    replies: Vec::new(),
                    start: order.time,
                    end: order.time,
                });
                let step = |reply: &LeaseReply<'_>| reply.row.reply.and_then(|reply| reply.step);
                let last = lease.replies.iter().rev().find_map(step);
                let kept = lease.replies.last().map(|last| last.inactivity);
                let inactivity = match (last, reply.step) {
                    // The binding goes on, or there is none that could start.
                    (Some(last), Some(next)) if goes_on(last, next) => kept,
                    (_, None) => kept,
                    _ => None,
                }
                .unwrap_or(reply.inactivity);
                lease.replies.push(LeaseReply {
                    order,
                    row,
                    inactivity,
                });
                lease.end = order.time.saturating_add(inactivity);
            }
            (LeaseRecord::Ended, _) if goes_on_with => {
                if let Some(mut lease) = open.take() {
                    lease.end = order.time;
                    ended.push(lease);
                }
            }
            _ => {}
        }
    }
    ended.extend(open);
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3600 * 1_000_000_000;

    /// Returns an O31 record of the client (`duid`, `iaid`), given by its message and
    /// valid lifetime in seconds.
    fn record(
        (duid, iaid): (u8, u32),
        (msg, valid_lifetime): (DaiDhcpv6Msg, u32),
        time: i64,
    ) -> DaiObservationBody {
        DaiObservationBody::Dhcpv6Lease {
            time,
            msg,
            duid: vec![duid],
            duid_type: 4,
            duid_mac: None,
            iaid,
            ip: "fd00::1".parse().unwrap(),
            prefix_len: None,
            valid_lifetime,
            preferred_lifetime: 0,
            server_duid: Vec::new(),
            server_ip: "fd00::2".parse().unwrap(),
            link_addr: None,
        }
    }

    fn row(body: DaiObservationBody, inactivity: i64, step: Option<LeaseStep>) -> EvidenceRow {
        let time = OrderKey::time_of(&body, 0);
        EvidenceRow {
            slot_start: time,
            sensor: String::new(),
            body,
            first_seen: time,
            verified: false,
            logon: None,
            arp: None,
            exclusion_end: None,
            choice: None,
            duid_endpoint: None,
            reply: Some(ReplyRow { inactivity, step }),
        }
    }

    fn ndp(mac: u8) -> LeaseStep {
        LeaseStep::Ndp(NdpStep {
            mac: [2, 0, 0, 0, 0, mac],
            choice: MacChoice::NotShared,
            slot_start: 0,
            seen: 0,
        })
    }

    /// Returns the start, the end and the number of the Replies of each lease.
    fn spans(rows: &[EvidenceRow]) -> Vec<(i64, i64, usize)> {
        let records = rows.iter().map(|row| (row.order(&[0; 16]), row));
        leases(records)
            .iter()
            .map(|lease| (lease.start, lease.end, lease.replies.len()))
            .collect()
    }

    const X: (u8, u32) = (1, 1);
    const REPLY: (DaiDhcpv6Msg, u32) = (DaiDhcpv6Msg::Reply, 3600);

    fn given(client: (u8, u32), time: i64) -> EvidenceRow {
        row(record(client, REPLY, time), HOUR, None)
    }

    #[test]
    fn a_lease_ends_without_a_reply_for_the_inactivity_time() {
        let rows = [given(X, 0), given(X, HOUR - 1), given(X, 2 * HOUR - 1)];
        assert_eq!(
            spans(&rows),
            [(0, 2 * HOUR - 1, 2), (2 * HOUR - 1, 3 * HOUR - 1, 1)]
        );
        assert_eq!(spans(&[]), []);
    }

    #[test]
    fn a_lease_ends_with_the_end_of_its_client_and_the_reply_of_another() {
        for ending in [
            (DaiDhcpv6Msg::Release, 3600),
            (DaiDhcpv6Msg::Decline, 0),
            (DaiDhcpv6Msg::Reply, 0),
        ] {
            for (client, ends) in [(X, true), ((2, 1), false), ((1, 2), false)] {
                let end = row(record(client, ending, 5), HOUR, None);
                let rows = [given(X, 0), end, given(X, 9)];
                let expected = if ends {
                    vec![(0, 5, 1), (9, 9 + HOUR, 1)]
                } else {
                    vec![(0, 9 + HOUR, 2)]
                };
                assert_eq!(spans(&rows), expected, "{ending:?} {client:?}");
            }
        }
        // The same DUID with another IAID is another client.
        for other in [(2, 1), (1, 2)] {
            let rows = [given(X, 0), given(other, 5), given(X, 9)];
            let expected = [(0, 5, 1), (5, 9, 1), (9, 9 + HOUR, 1)];
            assert_eq!(spans(&rows), expected);
            // Not before the time of the inactivity.
            let rows = [given(X, 0), given(other, 2 * HOUR)];
            assert_eq!(spans(&rows), [(0, HOUR, 1), (2 * HOUR, 3 * HOUR, 1)]);
        }
    }

    #[test]
    fn the_inactivity_time_is_that_of_the_reply_the_binding_starts_with() {
        let of = |time, hours: i64, step| row(record(X, REPLY, time), hours * HOUR, step);
        let mac = Some(LeaseStep::Mac);
        let ndp = |mac| Some(ndp(mac));
        for (steps, expected) in [
            // Without a binding, and with one that goes on.
            ([None, None], 1),
            ([mac, mac], 1),
            ([mac, Some(LeaseStep::Duid)], 1),
            ([mac, None], 1),
            ([ndp(1), ndp(1)], 1),
            // One that starts with the second Reply.
            ([None, mac], 5),
            ([ndp(1), mac], 5),
            ([mac, ndp(1)], 5),
            ([ndp(1), ndp(2)], 5),
        ] {
            let rows = [of(0, 1, steps[0]), of(9, 5, steps[1])];
            let end = 9 + expected * HOUR;
            assert_eq!(spans(&rows), [(0, end, 2)], "{steps:?}");
        }
        // An empty one between two does not make them two bindings.
        let rows = [of(0, 1, mac), of(5, 7, None), of(9, 5, mac)];
        assert_eq!(spans(&rows), [(0, 9 + HOUR, 3)]);
    }
}
