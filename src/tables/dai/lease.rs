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
//! and neighbor discovery. Only if the lease turns out to have ended before the O37 that
//! decided is it decided anew. Each Reply stores the step its device was decided by
//! ([`ReplyRow`]), and later ones take it over. `apply::lease` has the rules. A
//! Reply without a step is *empty*, and binds nothing.
//!
//! Whatever asks whose a lease is goes by the [`Decision`] of its Replies alone: the
//! bindings, a recomputation, and the certainty by confirmed reports (see
//! `host_evidence`). What only asks whether a MAC was seen goes by the one in the DUID
//! (see `address_site::evidence_mac`), whatever the step, and also for an empty Reply:
//! among others the confirmation of endpoint reports (`apply::report`), the sightings
//! that tell the site of an address (`address_site`) and those for automatic merges
//! (`auto_merge`). Whether a DUID can be linked asks for both (see
//! `Dai::has_device_by_mac`).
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
}

impl LeaseReply<'_> {
    pub(crate) fn is_decided(&self) -> bool {
        self.row.decision().is_some()
    }
}

/// The run of the Replies of one client at an address.
#[derive(Clone, Debug)]
pub(crate) struct Lease<'e> {
    pub(crate) client: Client<'e>,
    /// Its Replies in order, at least one.
    pub(crate) replies: Vec<LeaseReply<'e>>,
    /// The time of its first Reply.
    pub(crate) start: i64,
    /// When it ended, or ends without another Reply; that time is not part of it.
    pub(crate) end: i64,
    /// The inactivity time of its binding, or of the one it would have.
    inactivity: i64,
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

/// Returns whether the binding of a lease goes on from a Reply with the decision `last`
/// to the next decided one, with `next`, as far as the two tell: they name the same
/// endpoint, or both the holder of the MAC, and are by the same MAC of step 3 or both
/// not by step 3. The MAC in the DUID is the same, as the client is.
fn goes_on(last: Decision, next: Decision) -> bool {
    let chosen = |choice| match choice {
        Some(MacChoice::Endpoint(endpoint)) => Some(endpoint),
        Some(MacChoice::NotShared | MacChoice::Undecided) | None => None,
    };
    let named = |decision| match decision {
        Decision::Mac(choice) => (None, chosen(choice)),
        Decision::Endpoint(endpoint) => (None, Some(endpoint)),
        Decision::Ndp(step) => (Some(step.mac), chosen(Some(step.choice))),
    };
    named(last) == named(next)
}

/// Returns the leases of an address in order, given `records`, evidence rows of it in
/// the order they are applied in, all others than O31 records left out or not.
///
/// A lease starts with a Reply of a client that has none, and ends at the first of
///
/// - the inactivity time without a Reply, that of the binding of the lease or, while
///   it has none, of the one it would have. A binding starts with the first decided
///   Reply and with each whose decision names another endpoint or MAC than the one
///   before, and has the inactivity time of that Reply. The rows do not tell the
///   device. So where a binding goes on although they differ, being of the same device
///   by step 1 or 2, or starts anew although they do not, the inactivity time of the
///   lease is not that of the binding;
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
                    inactivity: reply.inactivity,
                });
                let mut before = lease.replies.iter().rev();
                let last = before.find_map(|reply| reply.row.decision());
                // An empty one starts no binding.
                if let Some(next) = row.decision()
                    && last.is_none_or(|last| !goes_on(last, next))
                {
                    lease.inactivity = reply.inactivity;
                }
                lease.replies.push(LeaseReply { order, row });
                lease.end = order.time.saturating_add(lease.inactivity);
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
        let of = |time, hours: i64, decision| {
            let mut row = row(record(X, REPLY, time), hours * HOUR, None);
            row.decide(decision);
            row
        };
        let [one, two] = [1, 2].map(Uuid::from_u128);
        let mac = |choice| Some(Decision::Mac(Some(choice)));
        let own = mac(MacChoice::NotShared);
        let linked = |endpoint| Some(Decision::Endpoint(endpoint));
        let shown = |n, choice| {
            let LeaseStep::Ndp(step) = ndp(n) else {
                unreachable!("a step 3");
            };
            Some(Decision::Ndp(NdpStep { choice, ..step }))
        };
        let ndp = |n| shown(n, MacChoice::NotShared);
        for (decisions, expected) in [
            // Without a binding, and with one that goes on.
            ([None, None], 1),
            ([own, own], 1),
            ([own, mac(MacChoice::Undecided)], 1),
            ([own, None], 1),
            ([linked(one), linked(one)], 1),
            ([mac(MacChoice::Endpoint(one)), linked(one)], 1),
            ([ndp(1), ndp(1)], 1),
            // One that starts with the second Reply.
            ([None, own], 5),
            ([linked(one), linked(two)], 5),
            ([own, linked(one)], 5),
            ([linked(one), own], 5),
            (
                [mac(MacChoice::Endpoint(one)), mac(MacChoice::Endpoint(two))],
                5,
            ),
            ([ndp(1), own], 5),
            ([own, ndp(1)], 5),
            ([ndp(1), ndp(2)], 5),
            (
                [
                    shown(1, MacChoice::Endpoint(one)),
                    shown(1, MacChoice::Endpoint(two)),
                ],
                5,
            ),
        ] {
            let rows = [of(0, 1, decisions[0]), of(9, 5, decisions[1])];
            let end = 9 + expected * HOUR;
            assert_eq!(spans(&rows), [(0, end, 2)], "{decisions:?}");
        }
        // An empty one between two does not make them two bindings.
        let rows = [of(0, 1, own), of(5, 7, None), of(9, 5, own)];
        assert_eq!(spans(&rows), [(0, 9 + HOUR, 3)]);
    }
}
