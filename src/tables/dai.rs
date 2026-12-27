//! The configuration tables of device identification (DAI).
//!
//! Device identification resolves sensor observations to devices per customer
//! and per *site*, a part of a customer's network in which an IP address names
//! one device at a time. A site lists sensors and *channels*, a combination of
//! sensor, input port and channel VLAN tag ([`ChannelMember`]), so that one
//! sensor can see several sites. A sensor no site lists is in the default site,
//! and a channel no site lists is in the site of its sensor. Six column
//! families hold the configuration:
//!
//! - `dai customer settings`: the settings of each customer, keyed by
//!   customer id;
//! - `dai customer sites`: the sites of each customer with the sensors and the
//!   channels each lists, keyed by customer id and site token;
//! - `dai relay sites`: the site of each DHCP relay of a customer, keyed by
//!   customer id, DHCP server IP and `giaddr`;
//! - `dai sensor site history`: the history of each sensor's assignment, its
//!   own site and the site of each of its listed channels, keyed by sensor
//!   name, effective time and customer id;
//! - `dai site policy guard`: a revision per customer that every write of the
//!   customer's DAI configuration, and every time series generation policy
//!   save, reads for update and increments;
//! - `dai sensor state`: the configuration epoch, the configuration hash and
//!   the observation state (last record and store times, next mark number,
//!   first cursor time, last move to another customer, last removal of its node)
//!   of each sensor, keyed by sensor name; see `sensor_move` and `lost_sensor`.
//!
//! Seventeen more hold the observations agents send and the agents' read
//! positions; see `cursor` (the restore generation and the cursors),
//! `observation` (storing a send), `lost_sensor` (what a customer keeps of a
//! sensor it lost), `cut_slot` (what agents left out), `ip_sent` (what addresses sent
//! themselves), `watched_time` (how long a sensor has watched) and `retention` (which is
//! applied in steps):
//!
//! - `dai meta`: the restore generation, under a fixed key;
//! - `dai cursors`: the cursor, read floor, confirmed slots, re-extract
//!   marks and arrival delays of each (sensor, kind), and whether a send of
//!   it has finished since the row was created;
//! - `dai slot sends` and `dai send parts`: each send of a slot and its
//!   staged parts, keyed by (sensor, kind, slot start, send id[, part]);
//! - `dai sensor gaps`: the ranges of each customer that a (sensor, kind) skipped
//!   by the catch-up limit, or had not delivered when the customer lost the
//!   sensor, keyed by (customer, sensor, kind, start);
//! - `dai sensor departures`: since when a customer had a sensor that it lost, and
//!   the last record time of the sensor then and whether it was recent, keyed by
//!   (customer, sensor, time of the loss);
//! - `dai cut slots`: the slots of each customer of which an agent left observations
//!   out because of a limit, with how many and the start of what was counted, keyed by
//!   (customer, sensor, kind, slot start);
//! - `dai cut slot notices`: when the change feed last got a change about the cut
//!   slots of a customer's (sensor, kind), keyed by (customer, sensor, kind);
//! - `dai sensor kind receipts`: when each (sensor, kind) last stored an
//!   observation, and the customer it was stored for, for which alone the row
//!   counts; see `kind_receipt`;
//! - `dai counters`: per customer, counter kind and date, and for the counts of
//!   account creations also per responding server or endpoint, and for those of
//!   `dai host ranges` per evidence;
//! - `dai earliest pending`: the earliest slot start among the `dai pending`
//!   rows of each (sensor, kind);
//! - `dai observations`, `dai observation summaries` and `dai pending`: the
//!   observations per slot, folded out of their slots, and not yet applied, each
//!   keyed by sensor, kind, identifier hash and the channel it names, if any, and
//!   the first and the last by slot start too; each names the customer it
//!   belongs to;
//! - `dai ip activity`: when each address of each customer's site was
//!   active;
//! - `dai ip sent`: when a sensor last recorded something that an address itself sent,
//!   keyed by (customer, site, address, sensor);
//! - `dai record gaps`: the end of each time in which a sensor recorded nothing for more
//!   than an hour, or in which nobody read what it recorded because device
//!   identification was turned on, keyed by (sensor, start).
//!
//! Four more hold the per-day counts of addresses and of advertised `IPv6`
//! prefixes that agents send to propose unregistered ranges, and the ranges an
//! operator ignores; see `range`:
//!
//! - `dai range blocks`: the counts of each address block or advertised
//!   prefix, keyed by (customer, sensor, date, evidence, block);
//! - `dai range subnets`: the DHCP subnets seen, keyed by (customer, sensor,
//!   date, subnet);
//! - `dai range days`: the lease, version, recollect mark, late subnets, by the
//!   customer they were reported for, and longest reported delay of each range
//!   day, keyed by (sensor, date, evidence);
//! - `dai range ignores`: the ranges each customer ignores, keyed by
//!   (customer, range).
//!
//! Twenty-two more hold the devices that slot application derives from the
//! pending observations and the operator operations change; see `device`
//! (their rows and the IP state lock), `binding` (the binding rules),
//! `apply` (slot application), `operator` (import, merge, split, state
//! change, service removal and the operator's classification), `classify`
//! (what is inferred of a device) and `device_retention`:
//!
//! - `dai resolver points`: the resolver point of each sensor;
//! - `dai devices`, `dai device identifiers` and `dai device aliases`: the
//!   devices of each customer, the device holding each strong identifier,
//!   and the current device of each id merged away;
//! - `dai bindings` and `dai device bindings`: each device holding an IP
//!   address at a site from a start to an end, keyed by (customer, site, IP,
//!   start), and its reverse index by device;
//! - `dai evidence` and `dai ip state`: the observations applied at each
//!   (customer, site, IP), and the order key of the latest binding evidence
//!   applied there;
//! - `dai fixed ips`: the device an operator fixed at a (customer, site,
//!   IP);
//! - `dai fixed ip ends`: until when each device an operator no longer fixes at a
//!   (customer, site, IP) was, keyed by these and the device;
//! - `dai conflicts`: the devices that claimed a strong identifier another
//!   device holds, with the state operators gave the conflict (see
//!   `conflict`);
//! - `dai services`, `dai software strings` and `dai device changes`: the
//!   services, software strings and change history of each device;
//! - `dai dhcp fingerprints`: observed bodies keyed by customer, MAC and hash;
//! - `dai device attributes`: observed bodies keyed by customer, device, kind
//!   and hash, with their latest attachment address;
//! - `dai device classification`: the type, OS and vendor of each device, set
//!   by an operator, reported by an endpoint on it (see `self_report`) or
//!   inferred with a classification pack, with the os and hardware tables it was
//!   computed with, keyed by customer and device;
//! - `dai arp macs`, `dai arp ips` and `dai arp creations`: the state O20
//!   (ARP) binding evidence decides from: the IP addresses each (customer,
//!   site, MAC, VLAN) was last seen with, the switch candidate of each
//!   (customer, site, IP), and the devices O20 created per (customer, site,
//!   UTC hour). O37 (neighbor discovery) shares the last two;
//! - `dai ndp macs` and `dai ndp exclusions`: the `IPv6` addresses each (customer,
//!   site, MAC, VLAN) was last seen with in O37, at most 128, and when their number
//!   had a MAC excluded, keyed by (customer, site, MAC, slot start).
//!
//! Two more hold what changed across a customer, for a reader that follows
//! it: new devices, changes of their type, OS family and roles, new services
//! and SSH server software versions, the first use of a device by an account,
//! the coverage alerts of its sites, the devices and members of privileged
//! groups that came to match a check and the observations agents left out; see
//! `change_feed`:
//!
//! - `dai change feed`: each change with the times it was recorded and
//!   observed, keyed by (customer, sequence number);
//! - `dai change feed heads`: the last sequence number of each customer.
//!
//! Two more hold the coverage of each site, the share of its active IP
//! addresses that resolve to a device, without the `IPv6` ones in networks
//! where no evidence is visible; see `coverage`:
//!
//! - `dai coverage daily`: the number of active IPs in each group, keyed by
//!   (customer, UTC date, site);
//! - `dai coverage state`: the alert of each site, keyed by (customer,
//!   site).
//!
//! Four more hold the checks a customer turns on to be told which devices and
//! accounts need attention, and what matches them; see `check`:
//!
//! - `dai check settings`: the revision, and whether each check is on, its
//!   thresholds and its baseline number, keyed by customer;
//! - `dai check matches`: the first match time and the reason of each match,
//!   keyed by (customer, check, device);
//! - `dai check state`: what the last finished evaluation of each check
//!   found, and the baselines of it that have not finished, keyed by
//!   (customer, check);
//! - `dai check account matches`: the first match time, the time of addition, who
//!   made the change and the account of each member of a privileged group that
//!   matches, keyed by (customer, check, domain SID, group SID, member SID).
//!
//! One more, `dai host port alerts`, holds an empty row for each detection of a
//! newly opened port of an endpoint, keyed by (customer, endpoint, IP protocol
//! number, port, time); see `port_alert`.
//!
//! One more, `dai duplicate candidates`, holds the pairs of devices that may
//! be the same one, keyed by (customer, smaller device id, larger device id);
//! see `duplicate_candidate`.
//!
//! One more, `dai classification recompute`, holds a single row: how far
//! bringing the devices of every customer to the applied classification pack
//! has come; see `recompute`.
//!
//! Eleven more hold the accounts that slot application derives from O4, O5
//! and O6 and that the logons and tickets of endpoints name (see `host_account`),
//! the devices they used, their SIDs, and the `NetBIOS` domains and realms it
//! learns; see `account`, `account_device`, `account_sid`, `account_change` and
//! `netbios`:
//!
//! - `dai accounts`: each account, keyed by (customer, account id);
//! - `dai account names` and `dai account bare names`: the account of each
//!   canonical name, or of each endpoint and name for an account local to an
//!   endpoint, and the non-machine domain accounts of each name part;
//! - `dai account evidence`: the authenticated logons of non-machine
//!   accounts, keyed by (customer, site, IP, time, account id, source);
//! - `dai logons`: the logon counts of each account, keyed by (customer,
//!   account id, date, source subject, target subject, protocol);
//! - `dai account devices`: the first and last time each non-machine account
//!   used each device, by a logon or a RADIUS session, keyed by (customer,
//!   account id, device);
//! - `dai account sids`: the account that a confirmed domain controller last
//!   named with each SID, and when, keyed by (customer, SID);
//! - `dai account changes`: the change history of each account, keyed by (customer,
//!   account id, time, sequence number);
//! - `dai netbios pending`: the authenticated NTLM and Kerberos logons
//!   awaiting a partner, keyed by (customer, site, IP, slot start, kind);
//! - `dai netbios realms`: the operator's realm and the learned realms of
//!   each `NetBIOS` domain, keyed by (customer, domain);
//! - `dai account aliases`: the current account of each account id merged
//!   away, keyed by (customer, old account id).
//!
//! Six more hold the evidence taken from the records endpoints produce,
//! which one agent at a time, the *extractor*, sends for each customer; see
//! `host` and, for the last three, `host_state`. An endpoint is no DAI sensor:
//! these rows have no cursor, config epoch or resolver point, and take no part
//! in an evidence gap:
//!
//! - `dai host observations`: each observation of a domain controller log
//!   (O13) or of a Windows (O14) or Linux (O15) logon, keyed by (customer,
//!   state, ...), where the state is unapplied, waiting or applied and what
//!   follows it orders the rows of that state for their reader;
//! - `dai host status`: the agent that is or last was the extractor, and its
//!   last status, keyed by customer;
//! - `dai host gaps`: the end and the cause of each time range whose records
//!   may be missing, keyed by (customer, start);
//! - `dai host state`: the latest state of each table the endpoints report of
//!   themselves (O16), keyed by (customer, section, endpoint, table), where one
//!   section holds the rows of the table and the other the rest: when the
//!   snapshot was taken and last confirmed, its host name and content hash, and
//!   whether it is partial;
//! - `dai host snapshots` and `dai host snapshot parts`: the snapshots of
//!   which parts are still missing and the parts held of them, keyed by
//!   (customer, endpoint, table, time taken[, part]).
//!
//! A host state table is *complete* if it is not partial: what it does not
//! hold is not on the host. A partial snapshot replaces only the stored rows
//! whose key it contains, which is the single row of the os and hardware
//! tables, (`name`, `address`) of an interface, (`protocol`, `address`,
//! `port`) of a listening port, (`name`, `publisher`) of software, and the
//! `sid`, else the `uid` or `gid`, else the `name` of a user or group. A table
//! holds at most 5,000 rows and texts of at most 512 bytes, and is partial if
//! it lost any to these limits. It is *confirmed* as of the latest time its
//! endpoint is known to have had this content.
//!
//! Two more hold the sessions the logons in those observations make; see
//! `host_logon` and `logon_session`:
//!
//! - `dai logon sessions`: the account, the way, the number, the remote IP with
//!   its subject and the end of each session, keyed by (customer, endpoint,
//!   start, hash of the session number);
//! - `dai account sessions`: an empty row for each session, keyed by (customer,
//!   account id, start, endpoint, hash of the session number).
//!
//! Two more hold what gives the addresses endpoints report a site, which an
//! endpoint, unlike a sensor, does not have:
//!
//! - `dai network sites`: the operator's table from networks to sites, whole,
//!   with its revision, keyed by customer; see `network_site`. A row of the
//!   table can be for the reports of one endpoint. For an address an endpoint
//!   reports, the *lookup* takes the row with the longest matching prefix
//!   among those of the endpoint, and only if none matches among those for
//!   every endpoint;
//! - `dai unknown site addresses`: when the site of an address was last
//!   unknown, keyed by (customer, source, IP), where the source tells an
//!   endpoint's own address from one in a server's record; see
//!   `address_site`, which has the rules that decide the site of each.
//!
//! Four more tie the enrolled endpoints to the devices; see `endpoint`:
//!
//! - `dai endpoint reports`: the latest status report of each endpoint, keyed
//!   by (customer, endpoint);
//! - `dai endpoint addresses`: the last time of each period in which an
//!   endpoint reported an address, keyed by (customer, endpoint, IP, first
//!   seen);
//! - `dai endpoints`: the first report time, the time of the report processed
//!   last, the hardware last taken over, the VDI state, the audit policy, the
//!   OS family, the duplicated key mark and the operator mark of each endpoint,
//!   when its first interface table was received and when devices were merged
//!   because of it, and what it is as a domain controller (see
//!   `domain_controller`), keyed by (customer, endpoint);
//! - `dai endpoint hardware`: the endpoints that have each hardware identifier
//!   now, keyed by (customer, identifier kind and value, endpoint).
//!
//! Three more merge the devices an endpoint tells are one machine; see
//! `endpoint_link`, `host_mac` and `auto_merge`:
//!
//! - `dai host macs`: the first and last time each endpoint reported a MAC
//!   address and the type of the adapter, keyed by (customer, MAC, endpoint);
//! - `dai merge queue`: the pairs to be merged without an operator, each with
//!   the time it was queued, the endpoint and the MAC, keyed by (customer,
//!   smaller device id, larger device id);
//! - `dai merge blocks`: the pairs an operator split, which are never merged
//!   without one, keyed likewise.
//!
//! One more, `dai host evidence`, holds the binding evidence that does not come
//! from sensors: the stretches in which an endpoint reported one of its own
//! addresses, and the machine accounts domain controllers logged, keyed by
//! (customer, site, IP, first time, kind, identifier hash). See `host_evidence` for
//! the rows, `endpoint_binding` for which reports count, and `binding` for what
//! they do.
//!
//! One more, `dai domains`, holds the DNS name of each directory domain and when a
//! confirmed domain controller last stated it, keyed by (customer, domain SID); see
//! `domain_controller`.
//!
//! Two more hold what the domain controllers tell of the privileged groups of their
//! domain; see `privileged_member`, `privileged_read` for their reads and
//! `administrator` for the administrators of a single host, of whom nothing is stored:
//!
//! - `dai privileged members`: when each member was first seen, added, by whom, and
//!   removed, keyed by (customer, domain SID, group SID, member SID);
//! - `dai privileged baselines`: the time of the first recent group table of each
//!   domain, keyed by (customer, domain SID).
//!
//! Two more link `DHCPv6` client ids (DUIDs) to the endpoints that reported the
//! addresses of their leases; see `duid_link`:
//!
//! - `dai duid devices`: the endpoint a DUID was linked to, whether another one
//!   supported it too, and when it was last used, keyed by (customer, DUID);
//! - `dai late dhcpv6 replies`: a sign that a Reply no MAC gave a device was applied
//!   late, with when the latest one was, keyed by (customer, IP).
//!
//! One more, `dai duid sightings`, holds which devices the leases of a DUID were given
//! to and which others were seen at their addresses, from which a run raises the
//! duplicate candidates of that evidence, keyed by (customer, DUID, device, reason, MAC,
//! lease); see `duid_sighting`.
//!
//! The MACs and the addresses endpoints reported also tell which of several
//! devices was using a MAC they share when a sensor saw it; see `mac_choice`. The
//! rows of the evidence, of the bindings and of RADIUS hold what was decided.
//!
//! One more, `dai host ranges`, holds the addresses outside the customer's
//! registered networks that endpoints report, per day: the distinct addresses, how
//! often they were counted and the sites decided for them, keyed by (customer, UTC
//! date, evidence, range), where the evidence is the log of a domain controller, a
//! logon or a server's interface table. See `host_range` for what counts, and
//! `range`, which proposes unregistered ranges from it together with the counts of
//! the sensors.
//!
//! Six more hold active query settings and display-only results; see `active_query`:
//!
//! - `dai active query settings` and `dai active query sites`: customer and site settings;
//! - `dai active query range guard`: the global revision serializing range writes;
//! - `dai active query ips`: the latest query round of each address;
//! - `dai active answers`: consecutive equal answers as intervals;
//! - `dai active query daily`: sent and answered counts per site, date and kind.
//!
//! Keys use the component encoding of the `senta` endpoint observation tables
//! (see `senta_endpoint`), so a prefix read by customer id, by sensor name,
//! by (sensor, kind), by (customer, sensor[, date]) or by (sensor, date)
//! returns exactly those rows. A *slot* is
//! `[slot_start, slot_start + 300 s)` with `slot_start` a multiple of 300 s,
//! and a *date* the UTC day of a time, as days since the UNIX epoch. Times
//! are `i64` nanoseconds since the UNIX epoch (UTC).
//!
//! # Transactions
//!
//! Every writer is one optimistic transaction, retried from the start on a
//! commit conflict, and a refusal commits nothing. Core DAI transactions take
//! no snapshot, and a scan is not tracked, so every writer of a customer's
//! core DAI configuration, and every policy save that checks the policy's
//! site, first reads the customer's `dai site policy guard` row for
//! update and increments it, before it reads any site, sensor site, relay
//! entry or policy its checks use. Two such writes for one customer
//! therefore conflict whichever commits first, and the retried one checks
//! again against the new state, at the time it reads after that guard in
//! each attempt rather than at the time of the first. A refusal of a site
//! write commits nothing and so finds no conflict; it counts only if the guard
//! did not change while it was found.
//!
//! A site write also moves the time series generation policies whose records it
//! moves; see `policy_site`. Assigning, fixing and deleting a policy, and
//! renaming a fixed one, do not take the guard, so the site write reads the
//! index and the row of each policy it moves for update, and conflicts with
//! them there.
//!
//! A coverage evaluation takes the guard the same way, so that the alert
//! states it writes and the ones a settings save, a site removal or a
//! customer's deletion removes never cross; see `coverage`.
//!
//! The reads that answer operators and lookups (`resolve`, `device_read`,
//! `status` and `occupancy`, on the state `view` loads, `host_read`, `name_read`,
//! `kind_receipt` and `coverage`) read
//! through one database [`Snapshot`] each instead of a transaction, so each
//! answers from one consistent state. Active query operations instead use optimistic transaction
//! snapshots. Their site writes also take the customer policy guard and a global
//! range guard, so concurrent range writes recheck all sites after a conflict.

mod account;
mod account_change;
mod account_device;
mod account_read;
mod account_sid;
pub use account_change::{
    DAI_ACCOUNT_CHANGE_MAX_ROWS, DaiAccountChange, DaiAccountChangeKey, DaiAccountChangeKind,
    DaiAccountChangeOrigin, DaiAccountPrivilege, DaiOperatorPrivilege, DaiPrivilegedGroup,
};
pub use account_read::{
    DAI_ACCOUNT_HISTORY_MAX_ROWS, DAI_ACCOUNT_LOGON_DAYS, DAI_ACCOUNT_LOGON_MAX_ROWS,
    DAI_ACCOUNT_SEARCH_MIN_CHARS, DAI_ACCOUNTS_BY_ID_MAX_IDS, DAI_SEARCH_MAX_ACCOUNTS,
    DaiAccountBinding, DaiAccountDetail, DaiAccountDeviceSession, DaiAccountError,
    DaiAccountFilter, DaiAccountKind, DaiAccountKindSource, DaiAccountListRow,
    DaiAccountsByIdError, DaiLocalAccount, DaiLogon, DaiLogonKey,
};
mod active_query;
mod address_site;
mod administrator;
mod apply;
mod auto_merge;
mod binding;
mod change_feed;
mod check;
mod classify;
mod conflict;
mod context;
mod coverage;
mod cursor;
mod cut_slot;
mod device;
mod device_read;
mod device_retention;
mod domain_controller;
mod duid_link;
mod duid_sighting;
mod duplicate_candidate;
mod endpoint;
mod endpoint_binding;
mod endpoint_link;
mod hash;
mod host;
mod host_account;
mod host_evidence;
mod host_logon;
mod host_mac;
mod host_range;
mod host_read;
mod host_state;
mod ip_sent;
mod kind_receipt;
mod lease;
mod logon_session;
mod logon_session_read;
mod lost_sensor;
mod mac_choice;
mod name_read;
mod netbios;
mod network_site;
mod observation;
mod observed;
mod occupancy;
mod operator;
mod policy_site;
mod port_alert;
mod privileged_member;
mod privileged_read;
mod radius;
mod range;
mod recompute;
mod resolve;
mod retention;
mod self_report;
mod sensor_move;
mod sensor_owner;
mod shared_candidate;
mod shared_ip;
mod site_map;
mod software_products;
mod unknown_fingerprints;
pub use unknown_fingerprints::{
    DaiFingerprintExport, DaiFingerprintExportRow, DaiFingerprintKind, DaiFingerprintLabel,
    DaiFingerprintLabelError, DaiFingerprintLabelFields, DaiFingerprintPageKey,
    DaiUnknownFingerprint,
};
mod status;
mod view;
mod watched_time;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use review_protocol::types::{DaiChannel, DaiObservationKind};
use rocksdb::{IteratorMode, OptimisticTransactionDB, Transaction};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;
use uuid::Uuid;

pub use self::active_query::{
    DaiActiveAnswer, DaiActiveQueryEnabledSite, DaiActiveQueryError, DaiActiveQueryKind,
    DaiActiveQueryKindCounts, DaiActiveQueryMdns, DaiActiveQueryNbns, DaiActiveQueryResult,
    DaiActiveQueryRound, DaiActiveQuerySettings, DaiActiveQuerySite, DaiActiveQuerySiteState,
    DaiActiveQuerySsdp, DaiActiveQueryStatus, DaiActiveQueryValue, DaiIpActiveKind,
    DaiIpActiveQuery, DaiSiteActiveQuery,
};
pub use self::address_site::{DAI_UNKNOWN_SITE_MAX_NETWORKS, DaiUnknownSiteNetwork};
pub use self::administrator::{DaiHostAdministrator, DaiHostAdministrators};
pub use self::apply::{DAI_APPLY_DEFAULT_MAX_COUNT, DaiPendingHead};
pub use self::auto_merge::{DAI_MERGE_DEFAULT_MAX_COUNT, DaiMergeRun};
pub use self::change_feed::{
    DAI_CHANGE_FEED_MAX_EXAMINED, DAI_CHANGE_FEED_MAX_LIMIT, DaiDeviceCheck, DaiFeedAccount,
    DaiFeedChange, DaiFeedChangeKind, DaiFeedDevice, DaiFeedEntry, DaiFeedError, DaiFeedOrder,
    DaiFeedPage, DaiFeedRequest,
};
pub use self::check::{
    DAI_DEVICE_SILENT_MAX_HOURS, DAI_DEVICE_SILENT_MIN_HOURS, DAI_ENDPOINT_MISSING_MAX_DAYS,
    DAI_ENDPOINT_MISSING_MIN_DAYS, DAI_PRIVILEGED_GROUP_ADDED_MAX_DAYS,
    DAI_PRIVILEGED_GROUP_ADDED_MIN_DAYS, DAI_SERVER_RANGES_MAX, DaiAccountMatch,
    DaiAccountMatchKey, DaiCheckError, DaiCheckEvaluation, DaiCheckMatch, DaiCheckMatchKey,
    DaiCheckReason, DaiCheckSettings, DaiCheckStatus, DaiChecks, DaiCriticalWithoutOwnerSettings,
    DaiCustomerChecks, DaiDeviceSilentSettings, DaiEndpointMissingSettings, DaiEolOsSettings,
    DaiGradeFloor, DaiMobileInServerRangeSettings, DaiNotJudgedReason,
    DaiPrivilegedGroupAddedSettings, DaiServerRange,
};
pub use self::conflict::{DaiConflict, DaiConflictKey, DaiConflictState};
pub use self::context::{
    DAI_CONTEXT_EDIT_MAX_DEVICES, DAI_DEVICE_MAX_TAGS, DAI_OWNER_MAX_CHARS, DAI_TAG_MAX_CHARS,
    DaiBulkContextEdit, DaiCriticality, DaiDeviceContextEdit, DaiDeviceTag, DaiMergeValue,
    DaiValueChange,
};
pub use self::coverage::{
    DAI_COVERAGE_MAX_SUBNETS, DAI_IPV6_NETWORKS_MAX, DaiCoverage, DaiCoverageCounts,
    DaiCoverageDay, DaiIpv6Network, DaiIpv6Visibility, DaiSiteCoverage, DaiSubnetCoverage,
};
pub(crate) use self::cursor::{is_marked_restored, mark_restored};
pub use self::cut_slot::{DAI_CUT_SLOTS_MAX_ENTRIES, DaiCutSlots};
pub use self::device_read::{
    DAI_DEVICES_BY_ID_MAX_IDS, DAI_SEARCH_MAX_MATCHES, DaiActivity, DaiAliasReason, DaiBindingSpan,
    DaiChangeKind, DaiChangeOp, DaiChangeReason, DaiChangeSource, DaiCurrentIp, DaiDeviceAlias,
    DaiDeviceBinding, DaiDeviceChange, DaiDeviceChangeKey, DaiDeviceDetail, DaiDeviceFilter,
    DaiDeviceIdentifier, DaiDeviceListRow, DaiDeviceName, DaiDevicesByIdError,
    DaiEarlierIdentifier, DaiEarlierOwner, DaiFieldChange, DaiIpDeviceFilter, DaiIpDeviceRow,
    DaiIpFamily, DaiIpOnlyNetwork, DaiNameSource, DaiOrigin, DaiPage, DaiPageDirection,
    DaiPageRequest, DaiSearchMatch, DaiSearchMatchKind, DaiSearchResult, DaiSearchTarget,
    DaiService, DaiSoftware, DaiSoftwareProduct, DaiSoftwareProductVersion, DaiTimeRange,
};
pub use self::domain_controller::{DaiDomainController, DaiStatedDomain};
pub use self::duplicate_candidate::{
    DaiDuplicateCandidate, DaiDuplicateCandidateError, DaiDuplicateCandidatePageKey,
    DaiDuplicateCandidateState, DaiDuplicateDevice, DaiDuplicateEvidence, DaiSharedFingerprint,
    DaiSharedName,
};
pub use self::endpoint::{
    DAI_PROCESS_MAX_ENDPOINTS, DaiAuditPolicyState, DaiDeviceEndpoint, DaiEndpointAddress,
    DaiEndpointHardware, DaiEndpointReport, DaiEndpointReportTimes, DaiReportedEndpoint,
    DaiVdiState,
};
pub use self::hash::{DaiNetworks, dai_network_digest};
pub use self::host::{
    DAI_HOST_APPLY_DEFAULT_MAX_COUNT, DaiEndpointDailyCount, DaiHostBacklog,
    DaiHostCollectionStatus, DaiHostEndpointCount, DaiHostExtractor, DaiHostGap, DaiHostGapCause,
};
pub use self::host_mac::{DaiMacEndpoint, DaiSharedMac};
pub use self::host_read::{
    DAI_HOST_READ_MAX_LIMIT, DaiDeviceHost, DaiHostPage, DaiHostPort, DaiHostReadError,
    DaiHostSoftware, DaiHostTableRows, DaiHostTableSource,
};
pub use self::host_state::{DaiHostSnapshotOutcome, DaiHostState};
pub use self::kind_receipt::DaiSensorKindReceipt;
pub use self::logon_session::DaiLogonEndReason;
pub use self::logon_session_read::{
    DAI_LOGON_SESSION_MAX_ROWS, DaiDeviceLogon, DaiDeviceLogonKey, DaiLogonSession,
    DaiLogonSessionKey,
};
pub use self::name_read::{DAI_NAMES_BY_ID_MAX_IDS, DaiNameById, DaiNames, DaiNamesByIdError};
pub use self::netbios::{DaiNetbiosLearned, DaiNetbiosRealm, DaiNetbiosRealms};
pub use self::network_site::{DAI_NETWORK_SITES_MAX_ROWS, DaiNetworkSite, DaiNetworkSites};
pub use self::observation::{DaiBatchError, DaiStoreOutcome};
pub use self::observed::{DaiDhcpFingerprint, DaiObservedAttribute};
pub use self::occupancy::DaiDeviceOccupancyError;
pub use self::operator::{
    DAI_IMPORT_MAX_ROWS, DAI_STATE_CHANGE_MAX_DEVICES, DaiActivityChange, DaiDeviceError,
    DaiIdentifier, DaiIdentifierKind, DaiImportOutcome, DaiImportRow, DaiImportRowError,
    DaiVerdict,
};
pub use self::policy_site::{DaiFollowedSite, DaiFollowingPolicy, DaiSiteWriteCheck};
pub(crate) use self::port_alert::PortAlert;
pub use self::privileged_read::{DaiAccountGroup, DaiPrivilegedDomain};
pub use self::range::{
    DaiIgnoredRange, DaiRangeCandidate, DaiRangeCandidateEvidence, DaiRangeError,
};
pub(super) use self::range::{evidence_from_number, evidence_number};
pub use self::recompute::DaiRecomputeState;
pub(crate) use self::recompute::{RECOMPUTE_KEY, RecomputeRow};
pub use self::resolve::{
    DAI_EXPLANATION_EVIDENCE_ROWS, DAI_RESOLVE_MAX_ITEMS, DaiAccountEvidenceSource, DaiCertainty,
    DaiDecidingBinding, DaiEndpointResolveAnswer, DaiEndpointResolveItem, DaiEvidenceRef,
    DaiEvidenceSource, DaiExplanation, DaiGapCause, DaiPastIp, DaiResolveAnswer, DaiResolveError,
    DaiResolveItem, DaiResolveItemError, DaiResolveOptions, DaiResolveWhen, DaiResolvedAccount,
    DaiResolvedEndpoint, DaiSubjectKind,
};
pub use self::retention::DaiRetentionRun;
pub use self::self_report::DAI_SELF_REPORT_MAX_DEVICES;
pub use self::shared_candidate::{
    DaiSharedIpCandidate, DaiSharedIpCandidateError, DaiSharedIpCandidateState,
};
pub use self::shared_ip::{DaiSharedIp, DaiSharedIpEntry, DaiSharedIps};
pub use self::status::{
    DaiCatchupGap, DaiCollectionStatus, DaiCursorLag, DaiDailyCount, DaiKindReceipt,
    DaiSensorCollection, DaiServerDailyCount, DaiSiteCollection,
};
pub use self::view::DaiComparedValue;
use super::senta_endpoint::{KeyReader, KeyWriter};
use crate::{
    ChannelMember, EXCLUSIVE, IndexedTable, Map, NodeTable, TimeSeriesGenerationPolicy,
    classification::Classification,
};

/// The length of a 5-minute period, in nanoseconds; a site change takes
/// effect at the first whole multiple of it after the change.
const FIVE_MINUTES: i64 = 300 * 1_000_000_000;
/// The default inactivity multiplier of the lease time.
const DEFAULT_INACTIVITY_MULTIPLIER: u32 = 2;
/// The default inactivity time when there is no lease: 24 hours, in seconds.
const DEFAULT_NO_LEASE_INACTIVITY_SECS: u64 = 24 * 60 * 60;
/// The default evidence aging time: 180 days, in seconds.
const DEFAULT_EVIDENCE_AGING_SECS: u64 = 180 * 24 * 60 * 60;
/// The default history period, in days.
const DEFAULT_HISTORY_RETENTION_DAYS: u32 = 180;
/// The history periods a customer can have, in days.
const HISTORY_RETENTION_DAYS: std::ops::RangeInclusive<u32> = 90..=365;
/// The number of characters of a site token.
const SITE_TOKEN_LEN: usize = 8;
/// The characters a site token is drawn from.
const SITE_TOKEN_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
/// The characters a site's display name may not contain.
const FORBIDDEN_SITE_NAME_CHARS: [char; 4] = ['|', ';', ',', '"'];
/// The observation kinds sensors are read for, in the order of their numbers.
const KINDS: [DaiObservationKind; 18] = [
    DaiObservationKind::DhcpLease,
    DaiObservationKind::DhcpFingerprint,
    DaiObservationKind::DhcpServer,
    DaiObservationKind::Kerberos,
    DaiObservationKind::Ntlm,
    DaiObservationKind::AccountString,
    DaiObservationKind::Service,
    DaiObservationKind::SoftwareString,
    DaiObservationKind::MdnsAdvert,
    DaiObservationKind::ArpPair,
    DaiObservationKind::SynFingerprint,
    DaiObservationKind::DnsName,
    DaiObservationKind::RadiusSession,
    DaiObservationKind::NbnsLlmnrName,
    DaiObservationKind::SsdpAdvert,
    DaiObservationKind::Dhcpv6Lease,
    DaiObservationKind::IpActivity,
    DaiObservationKind::NeighborDiscovery,
];
/// The observation kinds a customer can turn on and off, in the order of
/// their numbers; every other kind of [`KINDS`] is always on.
const SETTABLE_KINDS: [DaiObservationKind; 10] = [
    DaiObservationKind::DhcpFingerprint,
    DaiObservationKind::AccountString,
    DaiObservationKind::MdnsAdvert,
    DaiObservationKind::ArpPair,
    DaiObservationKind::SynFingerprint,
    DaiObservationKind::RadiusSession,
    DaiObservationKind::NbnsLlmnrName,
    DaiObservationKind::SsdpAdvert,
    DaiObservationKind::Dhcpv6Lease,
    DaiObservationKind::NeighborDiscovery,
];
/// The kinds of host evidence, taken from the records endpoints produce, in
/// the order of their numbers. A customer can turn each on and off, and all
/// are on by default. An endpoint is no DAI sensor, so none is in [`KINDS`].
const HOST_KINDS: [DaiObservationKind; 4] = [
    DaiObservationKind::DcLog,
    DaiObservationKind::WindowsLogon,
    DaiObservationKind::LinuxLogon,
    DaiObservationKind::HostState,
];
/// The settable kinds a customer with no stored settings has off.
const DEFAULT_DISABLED_KINDS: [DaiObservationKind; 1] = [DaiObservationKind::SynFingerprint];
/// The number of rows a retention or deletion transaction handles at most.
const ROWS_PER_TRANSACTION: usize = 1_000;

pub(crate) type Txn<'a> = Transaction<'a, OptimisticTransactionDB>;

/// Sensors grouped by site: each site token with its sensors.
type SiteGroups = Vec<(String, Vec<String>)>;

/// A raw key and value.
type RawRow = (Box<[u8]>, Box<[u8]>);

/// The device identification (DAI) settings of a customer.
///
/// A customer with no stored settings has the [`Default`] ones: disabled,
/// never enabled, the default durations, no realm, a coverage alert below
/// 50 percent, 180 days of history, all revisions 0, and every settable
/// observation kind and every host kind on except `SynFingerprint`, none
/// with an enable time.
///
/// The observation kinds O1, O3, O4, O5, O7, O8, O22 and O34 are always on.
/// The ten others that sensors are read for (`DhcpFingerprint`,
/// `AccountString`, `MdnsAdvert`, `ArpPair`, `SynFingerprint`,
/// `RadiusSession`, `NbnsLlmnrName`, `SsdpAdvert`, `Dhcpv6Lease` and
/// `NeighborDiscovery`) are settable per customer, in
/// [`observation_kinds`](Self::observation_kinds). Settings stored before one of
/// them was added are read with that kind off and without an enable time.
///
/// The *host kinds* `DcLog` (O13), `WindowsLogon` (O14), `LinuxLogon` (O15)
/// and `HostState` (O16) are what endpoints, not sensors, are read for. They
/// are settable too, in [`host_kinds`](Self::host_kinds), and are in nothing
/// that concerns a sensor. `EndpointReport` (O23) only names a source of
/// evidence and has no switch.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiSettings {
    /// Whether device account identification is enabled.
    pub device_account_identification: bool,
    /// When `device_account_identification` was last turned on, in
    /// nanoseconds since the UNIX epoch; `None` if it never was.
    pub last_enabled_time: Option<i64>,
    /// When `device_account_identification` was first turned on, in
    /// nanoseconds since the UNIX epoch; `None` if it never was. Once set it
    /// never changes.
    pub first_enabled_time: Option<i64>,
    /// Each settable observation kind with whether it is on, all ten in
    /// the order of their numbers.
    #[serde(deserialize_with = "all_settable_kinds")]
    pub observation_kinds: Vec<DaiObservationKindSetting>,
    /// The multiple of a lease time after which a device with a lease is
    /// inactive.
    pub inactivity_multiplier: u32,
    /// The time, in seconds, after which a device without a lease is
    /// inactive.
    pub no_lease_inactivity_secs: u64,
    /// The time, in seconds, after which evidence ages out.
    pub evidence_aging_secs: u64,
    /// The Kerberos realms confirmed to enforce pre-authentication, in the
    /// order given.
    pub kerberos_preauth_realms: Vec<String>,
    /// The threshold of the coverage alert: the whole percent of a site's
    /// active IPs resolving to a device below which the alert opens, 50 by
    /// default. 0 turns the alert off. For the IPs left out of the share, see
    /// [`Store::evaluate_dai_coverage`](crate::Store::evaluate_dai_coverage).
    pub coverage_alert_percent: u8,
    /// The *history period*: the days the history of the customer's devices
    /// and accounts is kept, 90 to 365, 180 by default. It holds whether
    /// device identification is on or off. See
    /// [`Store::apply_dai_retention_step`](crate::Store::apply_dai_retention_step).
    pub history_retention_days: u32,
    /// The settings revision, incremented by every settings write.
    pub revision: u64,
    /// The relay site table revision, incremented by every replacement of
    /// the table.
    pub relay_revision: u64,
    /// The revision of the operator-declared shared IP set.
    pub shared_ip_revision: u64,
    /// The `NetBIOS` realm table revision, incremented by every replacement of
    /// the table with
    /// [`Store::replace_dai_netbios_realms`](crate::Store::replace_dai_netbios_realms).
    pub netbios_revision: u64,
    /// Each host kind with whether it is on, all four in the order of their
    /// numbers.
    // Last, so that a row stored without it always ends early when read.
    pub host_kinds: Vec<DaiObservationKindSetting>,
}

impl Default for DaiSettings {
    fn default() -> Self {
        Self {
            device_account_identification: false,
            last_enabled_time: None,
            first_enabled_time: None,
            observation_kinds: SETTABLE_KINDS
                .into_iter()
                .map(|kind| DaiObservationKindSetting {
                    kind,
                    enabled: !DEFAULT_DISABLED_KINDS.contains(&kind),
                    enabled_at: None,
                })
                .collect(),
            host_kinds: HOST_KINDS
                .into_iter()
                .map(|kind| DaiObservationKindSetting {
                    kind,
                    enabled: true,
                    enabled_at: None,
                })
                .collect(),
            inactivity_multiplier: DEFAULT_INACTIVITY_MULTIPLIER,
            no_lease_inactivity_secs: DEFAULT_NO_LEASE_INACTIVITY_SECS,
            evidence_aging_secs: DEFAULT_EVIDENCE_AGING_SECS,
            kerberos_preauth_realms: Vec::new(),
            coverage_alert_percent: coverage::DEFAULT_ALERT_PERCENT,
            history_retention_days: DEFAULT_HISTORY_RETENTION_DAYS,
            revision: 0,
            relay_revision: 0,
            shared_ip_revision: 0,
            netbios_revision: 0,
        }
    }
}

#[cfg(test)]
thread_local! {
    // Enabled only while a test measures customer-wide scans on its thread.
    static CUSTOMER_SCAN_COUNT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

impl DaiSettings {
    /// Returns whether observations of `kind` are collected for the
    /// customer: always for a sensor kind that is always on, for a settable
    /// sensor kind or a host kind while it is on, and never for
    /// `EndpointReport`, of which there are no observations.
    #[must_use]
    pub fn is_kind_enabled(&self, kind: DaiObservationKind) -> bool {
        if KINDS.contains(&kind) && !SETTABLE_KINDS.contains(&kind) {
            return true;
        }
        self.kind_setting(kind)
            .is_some_and(|setting| setting.enabled)
    }

    /// Returns the stored setting of `kind`, a settable sensor kind or a host
    /// kind, or `None` for any other.
    fn kind_setting(&self, kind: DaiObservationKind) -> Option<&DaiObservationKindSetting> {
        self.observation_kinds
            .iter()
            .chain(&self.host_kinds)
            .find(|setting| setting.kind == kind)
    }

    /// Returns the host kinds that are on, in the order of their numbers: the
    /// `kinds` of the customer in the host evidence configuration.
    #[must_use]
    pub fn enabled_host_kinds(&self) -> Vec<DaiObservationKind> {
        HOST_KINDS
            .into_iter()
            .filter(|kind| self.is_kind_enabled(*kind))
            .collect()
    }

    /// Returns whether any host evidence is collected for the customer:
    /// whether device identification and at least one host kind are on.
    fn collects_host_evidence(&self) -> bool {
        self.device_account_identification
            && HOST_KINDS
                .into_iter()
                .any(|kind| self.is_kind_enabled(kind))
    }

    /// Returns the settable sensor kinds that are on, in the order of their
    /// numbers: the `kinds` of the customer's sensors in the
    /// extractor configuration.
    #[must_use]
    pub fn enabled_observation_kinds(&self) -> Vec<DaiObservationKind> {
        SETTABLE_KINDS
            .into_iter()
            .filter(|kind| self.is_kind_enabled(*kind))
            .collect()
    }

    /// Returns the effective enable time of `kind`: the later of the kind's
    /// `enabled_at` and `last_enabled_time`, or `last_enabled_time` alone
    /// when the kind has no `enabled_at` or is always on; `None` if neither
    /// is set.
    #[must_use]
    pub fn effective_enable_time(&self, kind: DaiObservationKind) -> Option<i64> {
        let kind_enabled_at = self
            .kind_setting(kind)
            .and_then(|setting| setting.enabled_at);
        // `None` orders before every time, so the later of the two is
        // whichever is set when only one is.
        kind_enabled_at.max(self.last_enabled_time)
    }

    /// Returns the start of the history period at `now`: a row of the
    /// history whose time is before it has expired.
    ///
    /// Both the retention run and the application of observations decide by
    /// it.
    fn history_start(&self, now: i64) -> i64 {
        now.saturating_sub(i64::from(self.history_retention_days).saturating_mul(cursor::DAY))
    }
}

/// Whether a settable observation kind is on for a customer, in
/// [`DaiSettings::observation_kinds`] and [`DaiSettings::host_kinds`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DaiObservationKindSetting {
    /// The observation kind.
    pub kind: DaiObservationKind,
    /// Whether observations of the kind are collected.
    pub enabled: bool,
    /// When the kind was last turned on, in nanoseconds since the UNIX
    /// epoch; `None` while it is off, and for a kind on since the customer's
    /// default settings.
    pub enabled_at: Option<i64>,
}

/// The settable fields of [`DaiSettings`], for
/// [`Store::set_dai_settings`](crate::Store::set_dai_settings).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSettingsUpdate {
    /// Whether device account identification is enabled.
    pub device_account_identification: bool,
    /// The settable observation kinds to have on, in any order; each one at
    /// most once, and none of the kinds that are always on. The settable
    /// kinds not listed are turned off.
    pub observation_kinds: Vec<DaiObservationKind>,
    /// At least 1.
    pub inactivity_multiplier: u32,
    /// At least 1.
    pub no_lease_inactivity_secs: u64,
    /// At least 1.
    pub evidence_aging_secs: u64,
    /// Non-empty names.
    pub kerberos_preauth_realms: Vec<String>,
    /// The threshold of the coverage alert, 0 to 100, where 0 turns the
    /// alert off; `None` keeps the stored one.
    pub coverage_alert_percent: Option<u8>,
    /// The history period in days, 90 to 365; `None` keeps the stored one.
    pub history_retention_days: Option<u32>,
    /// The host kinds to have on, in any order; each one at most once, and no
    /// other kind. The host kinds not listed are turned off, and an empty
    /// list turns all four off. `None` keeps the stored ones.
    pub host_kinds: Option<Vec<DaiObservationKind>>,
}

/// A site of a customer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiSite {
    /// The 8 characters of `[a-z0-9]` assigned to the site at its creation.
    pub token: String,
    /// The display name; empty for the default site only.
    pub name: String,
    /// The sensors listed in the site. The default site lists none: a sensor
    /// of the customer that no site lists is in the default site.
    pub sensors: Vec<String>,
    /// The channels listed in the site; the default site can list some too. A
    /// channel that no site lists is in the site of its sensor.
    ///
    /// Two channels are the same only if all three parts are equal: a
    /// `channel_vlan` of `None` is a value of its own, not a wildcard. Within
    /// a customer a channel is in at most one site, and is listed there once.
    /// It can be listed in the site its sensor is in, and stays there when the
    /// sensor moves. It need not have a name in the `channels` table. Its
    /// `input_port` is not empty, and its `channel_vlan` is `None` or 1 to 4094.
    pub channels: Vec<ChannelMember>,
    /// Whether this is the customer's default site.
    pub is_default: bool,
}

/// What an update of a site replaces. A field that is `None` leaves what is
/// stored as it is.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DaiSiteUpdate<'a> {
    /// The display name. The default site has none, so it must be `None` for
    /// that site.
    pub name: Option<&'a str>,
    /// All sensors the site is to list. The default site lists none, so it
    /// must be `None` for that site, not an empty list.
    pub sensors: Option<&'a [String]>,
    /// All channels the site is to list; an empty list removes them all.
    pub channels: Option<&'a [ChannelMember]>,
}

/// The sites in use of a customer.
///
/// They are the site of each sensor of the customer, one it has in the node
/// table or one its sites list, and the site of each listed channel. A sensor
/// known only because a channel names it does not add its own site.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiSitesInUse {
    /// Whether the customer is multi-site: two or more sites are in use.
    pub multi_site: bool,
    /// The token of the one site in use of a customer that is not multi-site,
    /// the default site if it has neither a sensor nor a listed channel.
    /// `None` for a multi-site customer and for one without a stored site.
    pub single_site: Option<String>,
}

/// An entry of a customer's relay site table: the site of the hosts whose
/// DHCP traffic the relay `giaddr` forwards to `dhcp_server`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaiRelaySite {
    /// The DHCP server the relay forwards to.
    pub dhcp_server: IpAddr,
    /// The relay agent address; never unspecified.
    pub giaddr: IpAddr,
    /// The token of the site.
    pub site: String,
}

/// A customer's relay site table and its revision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiRelaySites {
    /// The entries, ordered by DHCP server IP and then `giaddr`, `IPv4`
    /// before `IPv6`.
    pub entries: Vec<DaiRelaySite>,
    /// The relay site table revision of the customer's settings.
    pub revision: u64,
}

/// A refusal of a write of a customer's DAI settings, sites, relay site
/// table, network-to-site table or `NetBIOS` realm table.
///
/// It is returned inside the `anyhow::Error` of the refusing method, so a
/// caller can `downcast_ref` it. A refused write commits nothing.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DaiConfigError {
    /// The owner names no current device of the customer.
    #[error("shared IP owner names no device of the customer")]
    UnknownSharedIpOwner { device: Uuid },
    /// A shared IP names an unknown site.
    #[error("shared IP site {site:?} is unknown")]
    UnknownSharedIpSite { site: String },
    /// A shared IP is unspecified.
    #[error("shared IP at site {site:?} is unspecified")]
    UnspecifiedSharedIp { site: String },
    /// A shared IP is listed twice.
    #[error("shared IP {ip} at site {site:?} is repeated")]
    DuplicateSharedIp { site: String, ip: IpAddr },
    /// A declared shared IP still names the site.
    #[error("site {token:?} has shared IPs")]
    SiteHasSharedIps { token: String },
    /// The expected revision is not the stored one.
    #[error("the expected revision is not the stored revision {stored}")]
    StaleRevision { stored: u64 },
    /// A settings field is out of range or empty, or `observation_kinds`
    /// lists a kind that is not a settable sensor kind or a kind twice, or
    /// `host_kinds` one that is not a host kind or a kind twice.
    #[error("the DAI setting {field} is out of range, empty or repeats a value")]
    InvalidSettings {
        /// The name of the [`DaiSettingsUpdate`] field.
        field: &'static str,
    },
    /// A display name is empty or contains one of `|`, `;`, `,` and `"`.
    #[error("site name {name:?} is empty or contains one of |;,\"")]
    InvalidSiteName { name: String },
    /// Another site of the customer has the display name.
    #[error("another site is named {name:?}")]
    DuplicateSiteName { name: String },
    /// The site is the default site, which cannot be removed or be given a
    /// name or sensors. Only its channels can be updated.
    #[error("site {token:?} is the default site, whose channels alone can be changed")]
    DefaultSiteFixed { token: String },
    /// The customer has no site of the token.
    #[error("no site has token {token:?}")]
    SiteNotFound { token: String },
    /// A listed name is not a sensor of the customer.
    #[error("{sensor:?} is not a sensor of the customer")]
    NotSensorOfCustomer { sensor: String },
    /// A list names the sensor twice.
    #[error("sensor {sensor:?} is listed twice")]
    DuplicateSensor { sensor: String },
    /// The `input_port` of a listed channel is empty.
    #[error("the input port of {channel:?} is empty")]
    EmptyChannelInputPort { channel: ChannelMember },
    /// The `channel_vlan` of a listed channel is neither `None` nor 1 to 4094.
    #[error("the channel VLAN of {channel:?} is not from 1 through 4094")]
    ChannelVlanOutOfRange { channel: ChannelMember },
    /// A list names the channel twice.
    #[error("{channel:?} is listed twice")]
    DuplicateChannel { channel: ChannelMember },
    /// The sensor of a listed channel is not a sensor of the customer.
    #[error("the sensor of {channel:?} is not a sensor of the customer")]
    ChannelNotOfCustomer { channel: ChannelMember },
    /// The site to remove lists sensors.
    #[error("site {token:?} still lists sensors")]
    SiteHasSensors { token: String },
    /// The site to remove lists channels.
    #[error("site {token:?} still lists channels")]
    SiteHasChannels { token: String },
    /// The relay site table names the site to remove.
    #[error("the relay site table names site {token:?}")]
    SiteInRelayTable { token: String },
    /// The network-to-site table names the site to remove.
    #[error("the network-to-site table names site {token:?}")]
    SiteInNetworkTable { token: String },
    /// The assignment in effect, or a scheduled one, still puts a sensor or a
    /// channel in the site to remove.
    #[error("a sensor or channel is still assigned to site {token:?}")]
    SiteStillAssigned { token: String },
    /// A relay entry's `giaddr` is unspecified (`0.0.0.0` or `::`).
    #[error("the giaddr of the relay entry for DHCP server {dhcp_server} is unspecified")]
    UnspecifiedGiaddr { dhcp_server: IpAddr },
    /// Two relay entries have the same DHCP server IP and `giaddr`.
    #[error("DHCP server {dhcp_server} and giaddr {giaddr} are listed twice")]
    DuplicateRelayEntry { dhcp_server: IpAddr, giaddr: IpAddr },
    /// A relay entry names a token that is not one of the customer's sites.
    #[error("no site has token {site:?}")]
    UnknownRelaySite { site: String },
    /// The network-to-site table to store is empty and the customer has no
    /// stored site, not even the default one: its DAI was never configured, or
    /// the customer was deleted.
    #[error("the customer has no stored site")]
    NoStoredSite,
    /// The network-to-site table to store has more than
    /// [`DAI_NETWORK_SITES_MAX_ROWS`] rows.
    #[error("a network-to-site table has at most {DAI_NETWORK_SITES_MAX_ROWS} rows, not {count}")]
    TooManyNetworkSites { count: usize },
    /// Two network-to-site rows have the same network, its host bits cleared,
    /// and the same `server`.
    #[error("{} is listed twice", network_row(.network, .server.as_ref()))]
    DuplicateNetworkSite {
        network: IpNet,
        server: Option<Uuid>,
    },
    /// A network-to-site row names a token that is not one of the customer's
    /// sites.
    #[error("no site has token {site:?}, which {} names", network_row(.network, .server.as_ref()))]
    UnknownNetworkSite {
        network: IpNet,
        server: Option<Uuid>,
        site: String,
    },
    /// The `server` of a network-to-site row is not an endpoint of the
    /// customer.
    #[error(
        "{server}, which the row of network {network} names, is not an endpoint of the customer"
    )]
    NotEndpointOfCustomer { network: IpNet, server: Uuid },
    /// The endpoint is unknown or belongs to another customer.
    #[error("{endpoint} is not an endpoint of the customer")]
    UnknownEndpoint { endpoint: Uuid },
    /// A `NetBIOS` realm table entry's domain or realm is empty after
    /// trimming, or contains one of `\`, `@` and `=`.
    #[error("the NetBIOS realm entry {domain:?} -> {realm:?} has an empty or invalid name")]
    InvalidNetbiosRealm {
        /// The entry's domain, as given.
        domain: String,
        /// The entry's realm, as given.
        realm: String,
    },
    /// Two `NetBIOS` realm table entries have the same domain once trimmed and
    /// uppercased.
    #[error("NetBIOS domain {domain:?} is listed twice")]
    DuplicateNetbiosDomain {
        /// The domain, trimmed and uppercased.
        domain: String,
    },
    /// The site write would take sensors of time series generation policies
    /// of the customer out of the site of the policy, together with their
    /// channels in it, and no other site has exactly what the policy counted
    /// for it to follow.
    #[error(
        "the site change would leave the time series generation policies {} without records of a \
         sensor in their site",
        list_policies(.policies)
    )]
    PoliciesLoseSensors {
        /// The id and name of each such policy, ordered by id.
        policies: Vec<(u32, String)>,
    },
    /// The site to remove is the site of time series generation policies, now
    /// or from a scheduled time on.
    #[error(
        "site {token:?} is the site of the time series generation policies {}",
        list_policies(.policies)
    )]
    SiteHasPolicies {
        token: String,
        /// The id and name of each such policy, ordered by id.
        policies: Vec<(u32, String)>,
    },
}

/// Names a network-to-site row for an error message.
fn network_row(network: &IpNet, server: Option<&Uuid>) -> String {
    match server {
        Some(server) => format!("the row of network {network} and server {server}"),
        None => format!("the row of network {network} without a server"),
    }
}

/// Lists `policies` for an error message.
fn list_policies(policies: &[(u32, String)]) -> String {
    policies
        .iter()
        .map(|(id, name)| format!("{id} ({name:?})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The stored value of a site.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct SiteValue {
    name: String,
    sensors: Vec<String>,
    channels: Vec<ChannelMember>,
    is_default: bool,
}

/// The stored value of a `dai sensor site history` row: the whole assignment
/// of the sensor in the customer's network from the row's effective time on.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct SensorSite {
    /// The site of the sensor itself.
    site: String,
    /// The site of each listed channel of the sensor, ordered by input port
    /// and channel VLAN tag.
    channels: Vec<ChannelSite>,
}

/// The site of a listed channel of a sensor.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct ChannelSite {
    input_port: String,
    channel_vlan: Option<u16>,
    site: String,
}

impl SensorSite {
    /// Returns the site of the sensor's channel: its own if it is listed, else
    /// that of the sensor.
    ///
    /// No listed channel has an empty input port, so one gives the site of the
    /// sensor.
    fn channel_site(&self, input_port: &str, channel_vlan: Option<u16>) -> &str {
        self.channels
            .iter()
            .find(|channel| {
                channel.input_port == input_port && channel.channel_vlan == channel_vlan
            })
            .map_or(&self.site, |channel| &channel.site)
    }

    /// Returns the site of an observation of the sensor: that of `channel`, the
    /// channel it names, or of the sensor if it names none.
    fn observation_site(&self, channel: Option<&DaiChannel>) -> &str {
        channel.map_or(&self.site, |channel| {
            self.channel_site(&channel.input_port, channel.channel_vlan)
        })
    }

    /// Returns the sites of the sensor and of its listed channels, which can
    /// repeat.
    fn sites(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.site.as_str())
            .chain(self.channels.iter().map(|channel| channel.site.as_str()))
    }
}

/// The stored value of a `dai sensor state` row.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct SensorState {
    /// The configuration epoch.
    epoch: u64,
    /// The hash of the sensor's configuration content, as last recorded.
    config_hash: Option<Vec<u8>>,
    /// The latest `last_record_time` of a finished send.
    last_record_time: Option<i64>,
    /// When a send of the sensor last finished.
    last_store_time: Option<i64>,
    /// The number the next re-extract mark of the sensor gets.
    next_mark: u64,
    /// The time of the cursor read that created the sensor's first cursor
    /// row; changed afterwards only when the sensor moves to another customer,
    /// to the time of the move.
    first_cursor_time: Option<i64>,
    /// The last move of the sensor name to another customer, or `None` if it
    /// never moved.
    moved: Option<sensor_move::SensorMove>,
    /// Since when no node gives the sensor name any more. `None` while one does, if
    /// none ever did, and if the sensor was a storage sensor then, which counts for
    /// no time.
    removed: Option<i64>,
}

impl SensorState {
    /// Returns the next mark number and advances it.
    fn take_mark(&mut self) -> u64 {
        let mark = self.next_mark;
        self.next_mark = self.next_mark.wrapping_add(1);
        mark
    }
}

/// Returns the number of an observation kind, the byte its keys hold.
pub(super) fn kind_number(kind: DaiObservationKind) -> u8 {
    match kind {
        DaiObservationKind::DhcpLease => 1,
        DaiObservationKind::DhcpFingerprint => 2,
        DaiObservationKind::DhcpServer => 3,
        DaiObservationKind::Kerberos => 4,
        DaiObservationKind::Ntlm => 5,
        DaiObservationKind::AccountString => 6,
        DaiObservationKind::Service => 7,
        DaiObservationKind::SoftwareString => 8,
        DaiObservationKind::DcLog => 13,
        DaiObservationKind::WindowsLogon => 14,
        DaiObservationKind::LinuxLogon => 15,
        DaiObservationKind::HostState => 16,
        DaiObservationKind::MdnsAdvert => 19,
        DaiObservationKind::ArpPair => 20,
        DaiObservationKind::SynFingerprint => 21,
        DaiObservationKind::DnsName => 22,
        DaiObservationKind::EndpointReport => 23,
        DaiObservationKind::RadiusSession => 27,
        DaiObservationKind::NbnsLlmnrName => 28,
        DaiObservationKind::SsdpAdvert => 29,
        DaiObservationKind::Dhcpv6Lease => 31,
        DaiObservationKind::IpActivity => 34,
        DaiObservationKind::NeighborDiscovery => 37,
    }
}

/// Returns the observation kind of number `number`, a sensor kind, a host
/// kind or `EndpointReport`, or `None` if no kind has it.
pub(super) fn kind_from_number(number: u8) -> Option<DaiObservationKind> {
    KINDS
        .into_iter()
        .chain(HOST_KINDS)
        .chain([DaiObservationKind::EndpointReport])
        .find(|kind| kind_number(*kind) == number)
}

/// The customer of each customer sensor.
///
/// A sensor's customer is the customer of the node carrying it: the one
/// customer for which [`NodeTable::sensor_names_in_transaction`] lists the
/// name. A name it lists for no customer, or for two or more, is not a
/// customer sensor, since no customer can be chosen for it. Every DAI read or
/// write that needs a sensor's customer decides it here.
#[derive(Debug, Default)]
pub(crate) struct CustomerSensors {
    customers: BTreeMap<String, u32>,
}

impl CustomerSensors {
    /// Builds the customer sensors from the (customer, name) pairs of the
    /// node table.
    pub(crate) fn new(names: BTreeSet<(u32, String)>) -> Self {
        let mut customers = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for (customer, name) in names {
            if ambiguous.contains(&name) {
                continue;
            }
            if customers.insert(name.clone(), customer).is_some() {
                customers.remove(&name);
                ambiguous.insert(name);
            }
        }
        Self { customers }
    }

    /// Returns the customer of `sensor`, or `None` if it is not a customer
    /// sensor.
    pub(crate) fn customer(&self, sensor: &str) -> Option<u32> {
        self.customers.get(sensor).copied()
    }

    /// Returns every customer sensor with its customer, in name order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.customers
            .iter()
            .map(|(name, customer)| (name.as_str(), *customer))
    }
}

/// A site table: the site each sensor and each listed channel is in, as the
/// sites list them.
struct Assignment<'a> {
    /// The default site's token; empty if the customer has none.
    default: &'a str,
    /// The site of each listed sensor.
    listed: HashMap<&'a str, &'a str>,
    /// The listed channels of each sensor, each with its site.
    channels: HashMap<&'a str, Vec<(&'a ChannelMember, &'a str)>>,
}

impl<'a> Assignment<'a> {
    fn new(sites: &'a [DaiSite]) -> Self {
        let mut default = "";
        let mut listed = HashMap::new();
        let mut channels: HashMap<_, Vec<_>> = HashMap::new();
        for site in sites {
            let token = site.token.as_str();
            if site.is_default {
                default = token;
            }
            for sensor in &site.sensors {
                listed.insert(sensor.as_str(), token);
            }
            for channel in &site.channels {
                channels
                    .entry(channel.sensor.as_str())
                    .or_default()
                    .push((channel, token));
            }
        }
        Self {
            default,
            listed,
            channels,
        }
    }

    /// Returns the site of `sensor` itself.
    fn site(&self, sensor: &str) -> &'a str {
        self.listed.get(sensor).copied().unwrap_or(self.default)
    }

    /// Returns the sensors that are listed or have a listed channel, which can
    /// repeat.
    fn sensors(&self) -> impl Iterator<Item = &'a str> {
        self.listed.keys().chain(self.channels.keys()).copied()
    }

    /// Returns the whole assignment of `sensor`.
    fn of(&self, sensor: &str) -> SensorSite {
        let mut channels: Vec<ChannelSite> = self
            .channels
            .get(sensor)
            .into_iter()
            .flatten()
            .map(|(channel, site)| ChannelSite {
                input_port: channel.input_port.clone(),
                channel_vlan: channel.channel_vlan,
                site: (*site).to_string(),
            })
            .collect();
        channels.sort_unstable();
        SensorSite {
            site: self.site(sensor).to_string(),
            channels,
        }
    }
}

/// A hook the tests run once, in the thread that set it, at a point of a
/// write or a read, to commit a concurrent change there.
#[cfg(test)]
type TestHook = Box<dyn FnOnce(&OptimisticTransactionDB)>;

/// The point of [`Dai::delete_prefix`] a [`PrefixHook`] is run at.
///
/// [`Dai::delete_range_days`] runs it at [`Listed`](Self::Listed) only.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PrefixStep {
    /// The keys are listed, and none is deleted.
    Listed,
    /// The rows of the listed keys are deleted.
    Deleted,
}

/// A hook the tests run at each step of each deletion by prefix, given the
/// table, until it returns `true`.
#[cfg(test)]
type PrefixHook = Box<dyn FnMut(&OptimisticTransactionDB, &Map<'_>, PrefixStep) -> bool>;

#[cfg(test)]
thread_local! {
    /// A hook the tests run once, in the thread that set it, right after the
    /// next site check of a policy save or judgement of the policies by a site
    /// write, or the checks of the next site removal or replacement of a network-to-site
    /// table, before that write commits.
    static AFTER_CHECKS: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, in
    /// [`Dai::relay_sites`] between its read of the entries and its read of
    /// the revision.
    static RELAY_READ: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, right before
    /// the next cursor read that creates rows, the next store of a part
    /// that stages or finishes it, the next range day send that stores its
    /// counts, the next report of late range records, the next coverage
    /// evaluation that writes, the next store of
    /// host observations or of an extractor status that writes, the next
    /// store of a part or confirmation of host snapshots that writes, the next
    /// application of host observations, the next store of an endpoint's
    /// report that writes, the next processing of endpoints, the next
    /// transaction of the retention that takes VDI endpoints off their devices,
    /// the next settings save that turns `HostState` on, the next creation or
    /// update of a site, or the last
    /// transaction of the next customer deletion that deletes its settings,
    /// commits.
    static BEFORE_COMMIT: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, in the next
    /// recomputation of an earliest pending slot, right after its scan of
    /// the pending rows.
    static PENDING_SCANNED: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run once, in the thread that set it, in the next
    /// catch-up skip, right after its scan of the existing gaps and before
    /// its tracked reads of them.
    static GAPS_SCANNED: std::cell::RefCell<Option<TestHook>> =
        const { std::cell::RefCell::new(None) };
    /// A hook the tests run, in the thread that set it, at each step of the
    /// deletions by prefix, until it returns `true`.
    static PREFIX_DELETION: std::cell::RefCell<Option<PrefixHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets the hook the deletions by prefix in this thread run.
#[cfg(test)]
fn set_prefix_hook(hook: PrefixHook) {
    PREFIX_DELETION.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Clears the hook of the deletions by prefix set in this thread, and returns
/// whether there was one, which had not returned `true` then.
#[cfg(test)]
fn clear_prefix_hook() -> bool {
    PREFIX_DELETION.with(|cell| cell.borrow_mut().take().is_some())
}

/// Runs the hook of the deletions by prefix set in this thread, if any, and
/// clears it if it returns `true`.
#[cfg(test)]
fn run_prefix_hook(db: &OptimisticTransactionDB, map: &Map<'_>, step: PrefixStep) {
    // Not borrowed while it runs, as it may delete by prefix itself.
    if let Some(mut hook) = PREFIX_DELETION.with(|cell| cell.borrow_mut().take())
        && !hook(db, map, step)
    {
        set_prefix_hook(hook);
    }
}

/// Sets the hook the next recomputation of an earliest pending slot in this
/// thread runs after its scan of the pending rows.
#[cfg(test)]
fn set_pending_scanned_hook(hook: TestHook) {
    PENDING_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the pending-scanned hook set in this thread, if any.
#[cfg(test)]
fn run_pending_scanned_hook(db: &OptimisticTransactionDB) {
    if let Some(hook) = PENDING_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// Sets the hook the next catch-up skip in this thread runs after its scan
/// of the existing gaps.
#[cfg(test)]
fn set_gaps_scanned_hook(hook: TestHook) {
    GAPS_SCANNED.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the gaps-scanned hook set in this thread, if any.
#[cfg(test)]
fn run_gaps_scanned_hook(db: &OptimisticTransactionDB) {
    if let Some(hook) = GAPS_SCANNED.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// Sets the hook the next of the writes [`BEFORE_COMMIT`] names in this
/// thread runs before it commits.
#[cfg(test)]
fn set_before_commit_hook(hook: TestHook) {
    BEFORE_COMMIT.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the before-commit hook set in this thread, if any.
#[cfg(test)]
fn run_before_commit_hook(db: &OptimisticTransactionDB) {
    if let Some(hook) = BEFORE_COMMIT.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// Sets the hook the next of the checks [`AFTER_CHECKS`] names in this thread
/// runs.
#[cfg(test)]
fn set_after_checks_hook(hook: TestHook) {
    AFTER_CHECKS.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the hook set in this thread, if any.
#[cfg(test)]
fn run_after_checks_hook(db: &OptimisticTransactionDB) {
    if let Some(hook) = AFTER_CHECKS.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// Sets the hook the next relay site table read in this thread runs.
#[cfg(test)]
fn set_relay_read_hook(hook: TestHook) {
    RELAY_READ.with(|cell| *cell.borrow_mut() = Some(hook));
}

/// Runs, and clears, the relay read hook set in this thread, if any.
#[cfg(test)]
fn run_relay_read_hook(db: &OptimisticTransactionDB) {
    if let Some(hook) = RELAY_READ.with(|cell| cell.borrow_mut().take()) {
        hook(db);
    }
}

/// Returns the current time in nanoseconds since the UNIX epoch.
pub(crate) fn now_nanos() -> Result<i64> {
    i64::try_from(jiff::Timestamp::now().as_nanosecond())
        .context("the current time is out of the range of nanosecond timestamps")
}

/// A source of the time, in nanoseconds since the UNIX epoch, a write checks
/// and records changes at.
///
/// A writer samples it inside each attempt of its transaction, after it has
/// read the customer's guard, so an attempt retried after a commit conflict
/// checks at the time of the retry rather than at the time of the first
/// attempt: a stale time could schedule a change at a boundary that has already
/// passed, or remove a site a policy has by then.
/// The store passes [`now_nanos`]; the tests pass fixed times and sequences.
pub(crate) trait Clock {
    /// Returns the current time.
    fn now(&self) -> Result<i64>;
}

impl<F: Fn() -> Result<i64>> Clock for F {
    fn now(&self) -> Result<i64> {
        self()
    }
}

/// A fixed time, for the tests.
#[cfg(test)]
impl Clock for i64 {
    fn now(&self) -> Result<i64> {
        Ok(*self)
    }
}

/// Returns the first 5-minute boundary strictly after `now`.
fn next_boundary(now: i64) -> Result<i64> {
    now.div_euclid(FIVE_MINUTES)
        .checked_add(1)
        .and_then(|periods| periods.checked_mul(FIVE_MINUTES))
        .ok_or_else(|| anyhow!("time {now} has no 5-minute boundary after it"))
}

/// Returns a new site token, one `is_taken` does not refuse.
fn new_site_token(is_taken: impl Fn(&str) -> bool) -> String {
    loop {
        let token: String = (0..SITE_TOKEN_LEN)
            .map(|_| {
                // The index is drawn below the length of the slice it indexes.
                char::from(SITE_TOKEN_CHARS[rand::random_range(0..SITE_TOKEN_CHARS.len())])
            })
            .collect();
        if !is_taken(&token) {
            return token;
        }
    }
}

/// Returns a site without a name, a sensor or a channel, with a token none of
/// `sites` has.
fn new_site(sites: &[DaiSite], is_default: bool) -> DaiSite {
    DaiSite {
        token: new_site_token(|token| sites.iter().any(|site| site.token == token)),
        name: String::new(),
        sensors: Vec::new(),
        channels: Vec::new(),
        is_default,
    }
}

fn customer_key(customer_id: u32) -> Vec<u8> {
    KeyWriter::default().u32(customer_id).finish()
}

fn site_key(customer_id: u32, token: &str) -> Vec<u8> {
    KeyWriter::default().u32(customer_id).str(token).finish()
}

fn relay_key(customer_id: u32, dhcp_server: IpAddr, giaddr: IpAddr) -> Vec<u8> {
    KeyWriter::default()
        .u32(customer_id)
        .ip(dhcp_server)
        .ip(giaddr)
        .finish()
}

fn sensor_key(sensor: &str) -> Vec<u8> {
    KeyWriter::default().str(sensor).finish()
}

fn sensor_site_key(sensor: &str, effective: i64, customer_id: u32) -> Vec<u8> {
    KeyWriter::default()
        .str(sensor)
        .i64(effective)
        .u32(customer_id)
        .finish()
}

/// Decodes a site row.
fn decode_site(key: &[u8], value: &[u8]) -> Result<(u32, DaiSite)> {
    let mut reader = KeyReader::new(key);
    let customer_id = reader.u32()?;
    let token = reader.str()?;
    reader.finish()?;
    let value: SiteValue = super::deserialize(value)?;
    Ok((
        customer_id,
        DaiSite {
            token,
            name: value.name,
            sensors: value.sensors,
            channels: value.channels,
            is_default: value.is_default,
        },
    ))
}

/// Decodes a relay site row.
fn decode_relay(key: &[u8], value: &[u8]) -> Result<DaiRelaySite> {
    let mut reader = KeyReader::new(key);
    reader.u32()?;
    let dhcp_server = reader.ip()?;
    let giaddr = reader.ip()?;
    reader.finish()?;
    Ok(DaiRelaySite {
        dhcp_server,
        giaddr,
        site: super::deserialize(value)?,
    })
}

/// Decodes the key of a `dai sensor site history` row: the sensor, the
/// effective time and the customer.
fn decode_sensor_site_key(key: &[u8]) -> Result<(String, i64, u32)> {
    let mut reader = KeyReader::new(key);
    let sensor = reader.str()?;
    let effective = reader.i64()?;
    let customer_id = reader.u32()?;
    reader.finish()?;
    Ok((sensor, effective, customer_id))
}

/// A database snapshot, which the reads that answer from one consistent
/// state read through.
pub(crate) type Snapshot<'d, D = OptimisticTransactionDB> = rocksdb::SnapshotWithThreadMode<'d, D>;

/// A reader of the DAI tables: a transaction, whose plain reads are not
/// tracked, or a [`Snapshot`].
pub(crate) trait DaiRead {
    /// Returns an iterator over the rows of `map` that `opts` selects,
    /// starting as `mode` says.
    fn iter_rows<'s>(
        &'s self,
        map: &Map<'_>,
        opts: rocksdb::ReadOptions,
        mode: IteratorMode,
    ) -> Box<dyn Iterator<Item = Result<RawRow, rocksdb::Error>> + 's>;

    /// Returns the value of `map` stored under `key`, without reading it for
    /// update.
    fn value(&self, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error>;
}

impl DaiRead for Txn<'_> {
    fn iter_rows<'s>(
        &'s self,
        map: &Map<'_>,
        opts: rocksdb::ReadOptions,
        mode: IteratorMode,
    ) -> Box<dyn Iterator<Item = Result<RawRow, rocksdb::Error>> + 's> {
        Box::new(self.iterator_cf_opt(map.cf, opts, mode))
    }

    fn value(&self, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        self.get_cf(map.cf, key)
    }
}

impl<D: rocksdb::DBAccess> DaiRead for Snapshot<'_, D> {
    fn iter_rows<'s>(
        &'s self,
        map: &Map<'_>,
        opts: rocksdb::ReadOptions,
        mode: IteratorMode,
    ) -> Box<dyn Iterator<Item = Result<RawRow, rocksdb::Error>> + 's> {
        let rows = self.iterator_cf_opt(map.cf, opts, mode);
        #[cfg(test)]
        let rows = rows.inspect(|_| snapshot_reads::note_row());
        Box::new(rows)
    }

    fn value(&self, map: &Map<'_>, key: &[u8]) -> Result<Option<Vec<u8>>, rocksdb::Error> {
        #[cfg(test)]
        snapshot_reads::note(map.cf, key);
        self.get_cf(map.cf, key)
    }
}

/// The rows a thread reads from a [`Snapshot`], by their keys and by iterators, for
/// tests of how often one is read and of how many are.
#[cfg(test)]
pub(crate) mod snapshot_reads {
    use std::{
        cell::{Cell, RefCell},
        ptr,
    };

    use rocksdb::ColumnFamily;

    /// The column family and the key of a read.
    type Read = (*const ColumnFamily, Vec<u8>);

    thread_local! {
        /// The reads of the thread, while they are noted.
        static NOTED: RefCell<Option<Vec<Read>>> = const { RefCell::new(None) };
        /// How many rows the iterators of the thread have returned.
        static ITERATED: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn note_row() {
        ITERATED.set(ITERATED.get() + 1);
    }

    /// Returns what `read` returns, with how many rows its iterators returned.
    pub(crate) fn iterated<T>(read: impl FnOnce() -> T) -> (T, usize) {
        let before = ITERATED.get();
        let result = read();
        (result, ITERATED.get() - before)
    }

    pub(super) fn note(cf: &ColumnFamily, key: &[u8]) {
        NOTED.with_borrow_mut(|noted| {
            if let Some(noted) = noted {
                noted.push((ptr::from_ref(cf), key.to_vec()));
            }
        });
    }

    /// Returns what `read` returns, with the keys it read in `cf`, in order.
    pub(crate) fn of<T>(cf: &ColumnFamily, read: impl FnOnce() -> T) -> (T, Vec<Vec<u8>>) {
        NOTED.set(Some(Vec::new()));
        let result = read();
        let noted = NOTED.take().unwrap_or_default();
        let keys = noted
            .into_iter()
            .filter(|(of, _)| ptr::eq(*of, cf))
            .map(|(_, key)| key)
            .collect();
        (result, keys)
    }
}

/// The DAI column families, with the node, network and policy tables their
/// checks read.
pub(crate) struct Dai<'d> {
    db: &'d OptimisticTransactionDB,
    /// The rule tables a computation of a device uses; `None` unless
    /// [`with_packs`](Self::with_packs) gave them.
    packs: Option<&'d Classification>,
    settings: Map<'d>,
    sites: Map<'d>,
    ip_os_families: Map<'d>,
    shared_ip_candidates: Map<'d>,
    duplicate_candidates: Map<'d>,
    shared_ips: Map<'d>,
    shared_ip_history: Map<'d>,
    relay_sites: Map<'d>,
    sensor_sites: Map<'d>,
    guard: Map<'d>,
    sensor_state: Map<'d>,
    meta: Map<'d>,
    cursors: Map<'d>,
    slot_sends: Map<'d>,
    send_parts: Map<'d>,
    sensor_gaps: Map<'d>,
    sensor_departures: Map<'d>,
    cut_slots: Map<'d>,
    cut_slot_notices: Map<'d>,
    sensor_kind_receipts: Map<'d>,
    counters: Map<'d>,
    earliest_pending: Map<'d>,
    observations: Map<'d>,
    summaries: Map<'d>,
    pending: Map<'d>,
    ip_activity: Map<'d>,
    ip_sent: Map<'d>,
    record_gaps: Map<'d>,
    range_blocks: Map<'d>,
    range_subnets: Map<'d>,
    range_days: Map<'d>,
    range_ignores: Map<'d>,
    resolver_points: Map<'d>,
    devices: Map<'d>,
    identifiers: Map<'d>,
    aliases: Map<'d>,
    bindings: Map<'d>,
    device_bindings: Map<'d>,
    evidence: Map<'d>,
    ip_state: Map<'d>,
    fixed_ips: Map<'d>,
    fixed_ip_ends: Map<'d>,
    conflicts: Map<'d>,
    services: Map<'d>,
    fingerprints: Map<'d>,
    attributes: Map<'d>,
    classifications: Map<'d>,
    software_products: Map<'d>,
    unknown_fingerprints: Map<'d>,
    unknown_fingerprint_devices: Map<'d>,
    fingerprint_labels: Map<'d>,
    software: Map<'d>,
    changes: Map<'d>,
    change_feed: Map<'d>,
    change_feed_heads: Map<'d>,
    coverage_daily: Map<'d>,
    coverage_state: Map<'d>,
    check_settings: Map<'d>,
    check_matches: Map<'d>,
    check_state: Map<'d>,
    check_account_matches: Map<'d>,
    host_port_alerts: Map<'d>,
    /// The addresses the endpoints reported, which `senta` status reports
    /// write; only read here.
    endpoint_ip_history: Map<'d>,
    accounts: Map<'d>,
    account_names: Map<'d>,
    account_bare_names: Map<'d>,
    account_evidence: Map<'d>,
    account_devices: Map<'d>,
    account_sids: Map<'d>,
    account_changes: Map<'d>,
    privileged_members: Map<'d>,
    privileged_baselines: Map<'d>,
    logons: Map<'d>,
    logon_sessions: Map<'d>,
    account_sessions: Map<'d>,
    netbios_pending: Map<'d>,
    netbios_realms: Map<'d>,
    radius_sessions: Map<'d>,
    account_bindings: Map<'d>,
    device_accounts: Map<'d>,
    account_aliases: Map<'d>,
    arp_macs: Map<'d>,
    arp_ips: Map<'d>,
    arp_creations: Map<'d>,
    ndp_macs: Map<'d>,
    ndp_exclusions: Map<'d>,
    active_query_settings: Map<'d>,
    active_query_sites: Map<'d>,
    active_query_range_guard: Map<'d>,
    active_query_ips: Map<'d>,
    active_answers: Map<'d>,
    active_query_daily: Map<'d>,
    recompute: Map<'d>,
    host_observations: Map<'d>,
    host_status: Map<'d>,
    host_gaps: Map<'d>,
    host_state: Map<'d>,
    host_snapshots: Map<'d>,
    host_snapshot_parts: Map<'d>,
    network_sites: Map<'d>,
    unknown_site_addresses: Map<'d>,
    /// The enrolled endpoints, which the `senta` writers write; only read
    /// here.
    senta_endpoints: Map<'d>,
    endpoint_reports: Map<'d>,
    endpoint_addresses: Map<'d>,
    endpoints: Map<'d>,
    endpoint_hardware: Map<'d>,
    host_macs: Map<'d>,
    merge_queue: Map<'d>,
    merge_blocks: Map<'d>,
    host_evidence: Map<'d>,
    domains: Map<'d>,
    host_ranges: Map<'d>,
    duid_devices: Map<'d>,
    duid_sightings: Map<'d>,
    late_dhcpv6_replies: Map<'d>,
}

impl<'d> Dai<'d> {
    /// Opens the DAI tables, or returns `None` if one of them does not
    /// exist.
    #[allow(clippy::too_many_lines)] // One line per table.
    pub(crate) fn open(db: &'d OptimisticTransactionDB) -> Option<Self> {
        Some(Self {
            db,
            packs: None,
            settings: Map::open(db, super::DAI_CUSTOMER_SETTINGS)?,
            sites: Map::open(db, super::DAI_CUSTOMER_SITES)?,
            ip_os_families: Map::open(db, super::DAI_IP_OS_FAMILIES)?,
            shared_ip_candidates: Map::open(db, super::DAI_SHARED_IP_CANDIDATES)?,
            duplicate_candidates: Map::open(db, super::DAI_DUPLICATE_CANDIDATES)?,
            shared_ips: Map::open(db, super::DAI_SHARED_IPS)?,
            shared_ip_history: Map::open(db, super::DAI_SHARED_IP_HISTORY)?,
            relay_sites: Map::open(db, super::DAI_RELAY_SITES)?,
            sensor_sites: Map::open(db, super::DAI_SENSOR_SITE_HISTORY)?,
            guard: Map::open(db, super::DAI_SITE_POLICY_GUARD)?,
            sensor_state: Map::open(db, super::DAI_SENSOR_STATE)?,
            meta: Map::open(db, super::DAI_META)?,
            cursors: Map::open(db, super::DAI_CURSORS)?,
            slot_sends: Map::open(db, super::DAI_SLOT_SENDS)?,
            send_parts: Map::open(db, super::DAI_SEND_PARTS)?,
            sensor_gaps: Map::open(db, super::DAI_SENSOR_GAPS)?,
            sensor_departures: Map::open(db, super::DAI_SENSOR_DEPARTURES)?,
            cut_slots: Map::open(db, super::DAI_CUT_SLOTS)?,
            cut_slot_notices: Map::open(db, super::DAI_CUT_SLOT_NOTICES)?,
            sensor_kind_receipts: Map::open(db, super::DAI_SENSOR_KIND_RECEIPTS)?,
            counters: Map::open(db, super::DAI_COUNTERS)?,
            earliest_pending: Map::open(db, super::DAI_EARLIEST_PENDING)?,
            observations: Map::open(db, super::DAI_OBSERVATIONS)?,
            summaries: Map::open(db, super::DAI_OBSERVATION_SUMMARIES)?,
            pending: Map::open(db, super::DAI_PENDING)?,
            ip_activity: Map::open(db, super::DAI_IP_ACTIVITY)?,
            ip_sent: Map::open(db, super::DAI_IP_SENT)?,
            record_gaps: Map::open(db, super::DAI_RECORD_GAPS)?,
            range_blocks: Map::open(db, super::DAI_RANGE_BLOCKS)?,
            range_subnets: Map::open(db, super::DAI_RANGE_SUBNETS)?,
            range_days: Map::open(db, super::DAI_RANGE_DAYS)?,
            range_ignores: Map::open(db, super::DAI_RANGE_IGNORES)?,
            resolver_points: Map::open(db, super::DAI_RESOLVER_POINTS)?,
            devices: Map::open(db, super::DAI_DEVICES)?,
            identifiers: Map::open(db, super::DAI_DEVICE_IDENTIFIERS)?,
            aliases: Map::open(db, super::DAI_DEVICE_ALIASES)?,
            bindings: Map::open(db, super::DAI_BINDINGS)?,
            device_bindings: Map::open(db, super::DAI_DEVICE_BINDINGS)?,
            evidence: Map::open(db, super::DAI_EVIDENCE)?,
            ip_state: Map::open(db, super::DAI_IP_STATE)?,
            fixed_ips: Map::open(db, super::DAI_FIXED_IPS)?,
            fixed_ip_ends: Map::open(db, super::DAI_FIXED_IP_ENDS)?,
            conflicts: Map::open(db, super::DAI_CONFLICTS)?,
            services: Map::open(db, super::DAI_SERVICES)?,
            fingerprints: Map::open(db, super::DAI_DHCP_FINGERPRINTS)?,
            attributes: Map::open(db, super::DAI_DEVICE_ATTRIBUTES)?,
            classifications: Map::open(db, super::DAI_DEVICE_CLASSIFICATION)?,
            unknown_fingerprints: Map::open(db, super::DAI_UNKNOWN_FINGERPRINTS)?,
            unknown_fingerprint_devices: Map::open(db, super::DAI_UNKNOWN_FINGERPRINT_DEVICES)?,
            fingerprint_labels: Map::open(db, super::DAI_FINGERPRINT_LABELS)?,
            software_products: Map::open(db, super::DAI_SOFTWARE_PRODUCTS)?,
            software: Map::open(db, super::DAI_SOFTWARE_STRINGS)?,
            changes: Map::open(db, super::DAI_DEVICE_CHANGES)?,
            change_feed: Map::open(db, super::DAI_CHANGE_FEED)?,
            change_feed_heads: Map::open(db, super::DAI_CHANGE_FEED_HEADS)?,
            coverage_daily: Map::open(db, super::DAI_COVERAGE_DAILY)?,
            coverage_state: Map::open(db, super::DAI_COVERAGE_STATE)?,
            check_settings: Map::open(db, super::DAI_CHECK_SETTINGS)?,
            check_matches: Map::open(db, super::DAI_CHECK_MATCHES)?,
            check_state: Map::open(db, super::DAI_CHECK_STATE)?,
            check_account_matches: Map::open(db, super::DAI_CHECK_ACCOUNT_MATCHES)?,
            host_port_alerts: Map::open(db, super::DAI_HOST_PORT_ALERTS)?,
            endpoint_ip_history: Map::open(db, super::SENTA_ENDPOINT_IP_HISTORY)?,
            accounts: Map::open(db, super::DAI_ACCOUNTS)?,
            account_names: Map::open(db, super::DAI_ACCOUNT_NAMES)?,
            account_bare_names: Map::open(db, super::DAI_ACCOUNT_BARE_NAMES)?,
            account_evidence: Map::open(db, super::DAI_ACCOUNT_EVIDENCE)?,
            account_devices: Map::open(db, super::DAI_ACCOUNT_DEVICES)?,
            account_sids: Map::open(db, super::DAI_ACCOUNT_SIDS)?,
            account_changes: Map::open(db, super::DAI_ACCOUNT_CHANGES)?,
            privileged_members: Map::open(db, super::DAI_PRIVILEGED_MEMBERS)?,
            privileged_baselines: Map::open(db, super::DAI_PRIVILEGED_BASELINES)?,
            logons: Map::open(db, super::DAI_LOGONS)?,
            logon_sessions: Map::open(db, super::DAI_LOGON_SESSIONS)?,
            account_sessions: Map::open(db, super::DAI_ACCOUNT_SESSIONS)?,
            netbios_pending: Map::open(db, super::DAI_NETBIOS_PENDING)?,
            netbios_realms: Map::open(db, super::DAI_NETBIOS_REALMS)?,
            radius_sessions: Map::open(db, super::DAI_RADIUS_SESSIONS)?,
            account_bindings: Map::open(db, super::DAI_ACCOUNT_BINDINGS)?,
            device_accounts: Map::open(db, super::DAI_DEVICE_ACCOUNTS)?,
            account_aliases: Map::open(db, super::DAI_ACCOUNT_ALIASES)?,
            arp_macs: Map::open(db, super::DAI_ARP_MACS)?,
            arp_ips: Map::open(db, super::DAI_ARP_IPS)?,
            arp_creations: Map::open(db, super::DAI_ARP_CREATIONS)?,
            ndp_macs: Map::open(db, super::DAI_NDP_MACS)?,
            ndp_exclusions: Map::open(db, super::DAI_NDP_EXCLUSIONS)?,
            active_query_settings: Map::open(db, super::DAI_ACTIVE_QUERY_SETTINGS)?,
            active_query_sites: Map::open(db, super::DAI_ACTIVE_QUERY_SITES)?,
            active_query_range_guard: Map::open(db, super::DAI_ACTIVE_QUERY_RANGE_GUARD)?,
            active_query_ips: Map::open(db, super::DAI_ACTIVE_QUERY_IPS)?,
            active_answers: Map::open(db, super::DAI_ACTIVE_ANSWERS)?,
            active_query_daily: Map::open(db, super::DAI_ACTIVE_QUERY_DAILY)?,
            recompute: Map::open(db, super::DAI_CLASSIFICATION_RECOMPUTE)?,
            host_observations: Map::open(db, super::DAI_HOST_OBSERVATIONS)?,
            host_status: Map::open(db, super::DAI_HOST_STATUS)?,
            host_gaps: Map::open(db, super::DAI_HOST_GAPS)?,
            host_state: Map::open(db, super::DAI_HOST_STATE)?,
            host_snapshots: Map::open(db, super::DAI_HOST_SNAPSHOTS)?,
            host_snapshot_parts: Map::open(db, super::DAI_HOST_SNAPSHOT_PARTS)?,
            network_sites: Map::open(db, super::DAI_NETWORK_SITES)?,
            unknown_site_addresses: Map::open(db, super::DAI_UNKNOWN_SITE_ADDRESSES)?,
            senta_endpoints: Map::open(db, super::SENTA_ENDPOINTS)?,
            endpoint_reports: Map::open(db, super::DAI_ENDPOINT_REPORTS)?,
            endpoint_addresses: Map::open(db, super::DAI_ENDPOINT_ADDRESSES)?,
            endpoints: Map::open(db, super::DAI_ENDPOINTS)?,
            endpoint_hardware: Map::open(db, super::DAI_ENDPOINT_HARDWARE)?,
            host_macs: Map::open(db, super::DAI_HOST_MACS)?,
            merge_queue: Map::open(db, super::DAI_MERGE_QUEUE)?,
            merge_blocks: Map::open(db, super::DAI_MERGE_BLOCKS)?,
            host_evidence: Map::open(db, super::DAI_HOST_EVIDENCE)?,
            domains: Map::open(db, super::DAI_DOMAINS)?,
            host_ranges: Map::open(db, super::DAI_HOST_RANGES)?,
            duid_devices: Map::open(db, super::DAI_DUID_DEVICES)?,
            duid_sightings: Map::open(db, super::DAI_DUID_SIGHTINGS)?,
            late_dhcpv6_replies: Map::open(db, super::DAI_LATE_DHCPV6_REPLIES)?,
        })
    }

    /// Returns the tables with the classification packs of the store, which
    /// every operation that may change an input of a device needs.
    pub(crate) fn with_packs(self, packs: &'d Classification) -> Self {
        Self {
            packs: Some(packs),
            ..self
        }
    }

    fn nodes(&self) -> Result<NodeTable<'d>> {
        NodeTable::open(self.db).context("node table must be present")
    }

    fn policies(&self) -> Result<IndexedTable<'d, TimeSeriesGenerationPolicy>> {
        IndexedTable::<TimeSeriesGenerationPolicy>::open(self.db)
            .context("time series generation policy table must be present")
    }

    /// Runs `attempt` in an optimistic transaction and commits it, retrying
    /// from the start on a commit conflict. A refusal `attempt` returns ends
    /// the write without committing.
    fn write<T>(&self, mut attempt: impl FnMut(&Txn<'_>) -> Result<T>) -> Result<T> {
        self.write_if(|txn| attempt(txn).map(|value| (value, true)))
    }

    /// Runs `attempt` in an optimistic transaction and, if it returns `true`
    /// with its value, commits it, retrying from the start on a commit
    /// conflict. With `false`, or a refusal, nothing is committed.
    fn write_if<T>(&self, mut attempt: impl FnMut(&Txn<'_>) -> Result<(T, bool)>) -> Result<T> {
        crate::util::retry_on_contention(|| {
            let txn = self.db.transaction();
            let (value, commit) = attempt(&txn)?;
            if commit {
                txn.commit().context("failed to commit DAI changes")?;
            }
            Ok(value)
        })
    }

    /// Runs `read` in a transaction that is never committed.
    fn read<T>(&self, read: impl FnOnce(&Txn<'_>) -> Result<T>) -> Result<T> {
        let txn = self.db.transaction();
        read(&txn)
    }

    /// Returns the rows of `map` whose key starts with `prefix`, as `txn`
    /// sees them, in key order. A transaction's scan is not tracked.
    fn scan(map: &Map<'_>, txn: &(impl DaiRead + ?Sized), prefix: &[u8]) -> Result<Vec<RawRow>> {
        #[cfg(test)]
        if prefix.len() == std::mem::size_of::<u32>() {
            CUSTOMER_SCAN_COUNT.with(|count| count.set(count.get().map(|value| value + 1)));
        }
        let mut opts = rocksdb::ReadOptions::default();
        if !prefix.is_empty() {
            opts.set_iterate_range(rocksdb::PrefixRange(prefix));
        }
        txn.iter_rows(map, opts, IteratorMode::Start)
            .map(|entry| entry.context("cannot read DAI configuration"))
            .collect()
    }

    /// Returns the keys of the rows of `map` whose key starts with `prefix`,
    /// read outside any transaction, in key order.
    fn scan_keys(&self, map: &Map<'_>, prefix: &[u8]) -> Result<Vec<Box<[u8]>>> {
        // The values, which can be large, are not kept.
        let mut keys = Vec::new();
        self.scan_rows(map, prefix, |key, _| {
            keys.push(key.into());
            Ok(false)
        })?;
        Ok(keys)
    }

    /// Returns the rows of `map` whose key starts with `prefix` and that
    /// `select` selects, read outside any transaction, in key order.
    fn scan_rows(
        &self,
        map: &Map<'_>,
        prefix: &[u8],
        mut select: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<Vec<RawRow>> {
        let mode = IteratorMode::Start;
        let iter = if prefix.is_empty() {
            self.db.iterator_cf(map.cf, mode)
        } else {
            let mut opts = rocksdb::ReadOptions::default();
            opts.set_iterate_range(rocksdb::PrefixRange(prefix));
            self.db.iterator_cf_opt(map.cf, opts, mode)
        };
        let mut rows = Vec::new();
        for entry in iter {
            let (key, value) = entry.context("cannot read DAI tables")?;
            if select(&key, &value)? {
                rows.push((key, value));
            }
        }
        Ok(rows)
    }

    /// Deletes every row of `map` whose key starts with `prefix`, in
    /// transactions of at most [`ROWS_PER_TRANSACTION`] rows.
    ///
    /// The keys are listed first, so a row added meanwhile under another key
    /// is left.
    fn delete_prefix(&self, map: &Map<'_>, prefix: &[u8]) -> Result<()> {
        let keys = self.scan_keys(map, prefix)?;
        #[cfg(test)]
        run_prefix_hook(self.db, map, PrefixStep::Listed);
        for chunk in keys.chunks(ROWS_PER_TRANSACTION) {
            self.write(|txn| {
                for key in chunk {
                    txn.delete_cf(map.cf, key)
                        .context("cannot delete DAI rows")?;
                }
                Ok(())
            })?;
        }
        #[cfg(test)]
        run_prefix_hook(self.db, map, PrefixStep::Deleted);
        Ok(())
    }

    /// Returns the row of `map` stored under `key`, read for update within
    /// `txn`, or `None` if there is none.
    fn get_row<T: DeserializeOwned>(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<Option<T>> {
        txn.get_for_update_cf(map.cf, key, EXCLUSIVE)
            .context("cannot read DAI tables")?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    /// Stores `value` under `key` in `map` within `txn`.
    fn put_row<T: Serialize>(txn: &Txn<'_>, map: &Map<'_>, key: &[u8], value: &T) -> Result<()> {
        txn.put_cf(map.cf, key, super::serialize(value)?)
            .context("cannot write DAI tables")
    }

    /// Deletes the row of `map` stored under `key` within `txn`.
    fn delete_row(txn: &Txn<'_>, map: &Map<'_>, key: &[u8]) -> Result<()> {
        txn.delete_cf(map.cf, key)
            .context("cannot delete from DAI tables")
    }

    /// Returns the customer sensors as `txn` sees the node table.
    pub(crate) fn customer_sensors_in(&self, txn: &Txn<'_>) -> Result<CustomerSensors> {
        Ok(CustomerSensors::new(
            self.nodes()?.sensor_names_in_transaction(txn)?,
        ))
    }

    // ---- The guard ----

    /// Reads the customer's `dai site policy guard` row for update and
    /// increments it within `txn`.
    ///
    /// Every write of the customer's DAI configuration, and every policy
    /// save that checks the policy's site, calls this before it reads any
    /// site, sensor site, relay entry or policy its checks use, so two of
    /// them for one customer conflict whichever commits first.
    /// Device merges also take this guard before scanning shared declarations
    /// and duplicate candidates, so a concurrent replacement cannot add an
    /// absorbed owner's address, nor a run a pair of an absorbed device,
    /// without forcing the merge to retry. A coverage evaluation takes it so
    /// that a write that removes alert states never leaves one behind.
    pub(crate) fn lock_customer(&self, txn: &Txn<'_>, customer_id: u32) -> Result<()> {
        let key = customer_key(customer_id);
        let revision: u64 = txn
            .get_for_update_cf(self.guard.cf, &key, EXCLUSIVE)
            .context("cannot read the DAI site policy guard")?
            .map(|value| super::deserialize(&value))
            .transpose()?
            .unwrap_or_default();
        let next = revision.wrapping_add(1);
        txn.put_cf(self.guard.cf, &key, super::serialize(&next)?)
            .context("cannot write the DAI site policy guard")
    }

    /// Returns the committed `dai site policy guard` row of the customer.
    fn guard_row(&self, customer_id: u32) -> Result<Option<Vec<u8>>> {
        self.db
            .get_cf(self.guard.cf, customer_key(customer_id))
            .context("cannot read the DAI site policy guard")
    }

    /// Returns an error [`retry_on_contention`](crate::util::retry_on_contention)
    /// retries on if the customer's guard row is no longer `guard`, that is, if
    /// a write that takes the guard committed since it was read.
    fn check_guard_unchanged(&self, customer_id: u32, guard: Option<&Vec<u8>>) -> Result<()> {
        if self.guard_row(customer_id)?.as_ref() == guard {
            Ok(())
        } else {
            bail!("Resource busy: the DAI configuration of the customer changed")
        }
    }

    /// Runs `attempt`, a write of the customer's site table that takes the
    /// guard, as [`write`](Self::write) does, and also from the start if it is
    /// refused while another write that takes the guard commits.
    ///
    /// The sites and the policies are read one after the other, so such a
    /// write in between can make `attempt` refuse a state that never was. A
    /// commit would find the conflict; a refusal never gets there.
    fn write_sites<T>(
        &self,
        customer_id: u32,
        mut attempt: impl FnMut(&Txn<'_>) -> Result<T>,
    ) -> Result<T> {
        self.write(|txn| {
            let guard = self.guard_row(customer_id)?;
            attempt(txn).or_else(|error| {
                self.check_guard_unchanged(customer_id, guard.as_ref())?;
                Err(error)
            })
        })
    }

    // ---- Settings ----

    /// Returns the customer's stored settings as `txn` sees them, reading
    /// them for update, or `None` if it has none.
    fn stored_settings(&self, txn: &Txn<'_>, customer_id: u32) -> Result<Option<DaiSettings>> {
        txn.get_for_update_cf(self.settings.cf, customer_key(customer_id), EXCLUSIVE)
            .context("cannot read DAI customer settings")?
            .map(|value| super::deserialize(&value))
            .transpose()
    }

    fn put_settings(&self, txn: &Txn<'_>, customer_id: u32, settings: &DaiSettings) -> Result<()> {
        txn.put_cf(
            self.settings.cf,
            customer_key(customer_id),
            super::serialize(settings)?,
        )
        .context("cannot write DAI customer settings")
    }

    /// Returns the customer's settings, or the defaults if it has none.
    pub(crate) fn settings(&self, customer_id: u32) -> Result<DaiSettings> {
        self.read(|txn| Ok(self.stored_settings(txn, customer_id)?.unwrap_or_default()))
    }

    /// Writes the customer's settings, given the expected settings revision,
    /// as [`Store::set_dai_settings`](crate::Store::set_dai_settings)
    /// describes, at the time `clock` gives, and returns the stored settings.
    pub(crate) fn set_settings(
        &self,
        customer_id: u32,
        expected_revision: u64,
        update: &DaiSettingsUpdate,
        clock: &dyn Clock,
    ) -> Result<DaiSettings> {
        check_settings(update)?;
        self.write(|txn| {
            self.lock_customer(txn, customer_id)?;
            let now = clock.now()?;
            let stored = self.stored_settings(txn, customer_id)?.unwrap_or_default();
            if stored.revision != expected_revision {
                return Err(DaiConfigError::StaleRevision {
                    stored: stored.revision,
                }
                .into());
            }
            let toggled =
                stored.device_account_identification != update.device_account_identification;
            let turned_on = toggled && update.device_account_identification;
            let last_enabled_time = if turned_on {
                Some(now)
            } else {
                stored.last_enabled_time
            };
            let first_enabled_time = match stored.first_enabled_time {
                None if turned_on => Some(now),
                time => time,
            };
            let observation_kinds =
                updated_kinds(&stored, &SETTABLE_KINDS, &update.observation_kinds, now);
            // No sensor is read for a host kind, so a change of them alone
            // moves no epoch and no cursor.
            let host_kinds = match &update.host_kinds {
                Some(enabled) => updated_kinds(&stored, &HOST_KINDS, enabled, now),
                None => stored.host_kinds.clone(),
            };
            let kinds_turned_on: Vec<DaiObservationKind> = observation_kinds
                .iter()
                .filter(|setting| setting.enabled && !stored.is_kind_enabled(setting.kind))
                .map(|setting| setting.kind)
                .collect();
            let kinds_changed = observation_kinds
                .iter()
                .any(|setting| setting.enabled != stored.is_kind_enabled(setting.kind));
            let coverage_alert_percent = update
                .coverage_alert_percent
                .unwrap_or(stored.coverage_alert_percent);
            let settings = DaiSettings {
                device_account_identification: update.device_account_identification,
                last_enabled_time,
                first_enabled_time,
                observation_kinds,
                host_kinds,
                inactivity_multiplier: update.inactivity_multiplier,
                no_lease_inactivity_secs: update.no_lease_inactivity_secs,
                evidence_aging_secs: update.evidence_aging_secs,
                kerberos_preauth_realms: update.kerberos_preauth_realms.clone(),
                coverage_alert_percent,
                history_retention_days: update
                    .history_retention_days
                    .unwrap_or(stored.history_retention_days),
                revision: stored.revision.wrapping_add(1),
                relay_revision: stored.relay_revision,
                shared_ip_revision: stored.shared_ip_revision,
                netbios_revision: stored.netbios_revision,
            };
            let mut sites = self.sites_in(txn, customer_id)?;
            self.ensure_default_site_in(txn, customer_id, &mut sites)?;
            if toggled || kinds_changed {
                let sensors = self.customer_sensors(txn, customer_id, &sites, &[])?;
                self.bump_epochs(txn, &sensors)?;
                // Cursors move only for the sensors the node table gives the
                // customer now: a sensor a site still lists may be another
                // customer's, and its cursors are that customer's.
                if turned_on || !kinds_turned_on.is_empty() {
                    let own: BTreeSet<String> = self
                        .customer_sensors_in(txn)?
                        .iter()
                        .filter(|(_, customer)| *customer == customer_id)
                        .map(|(sensor, _)| sensor.to_string())
                        .collect();
                    if turned_on {
                        let enabled: Vec<DaiObservationKind> = KINDS
                            .into_iter()
                            .filter(|kind| settings.is_kind_enabled(*kind))
                            .collect();
                        self.move_cursors_to_enable(txn, &own, &enabled, now, false)?;
                    }
                    self.move_cursors_to_enable(txn, &own, &kinds_turned_on, now, true)?;
                }
            }
            if turned_on {
                self.restart_recompute(txn, customer_id)?;
            }
            if turned_on || coverage_alert_percent != stored.coverage_alert_percent {
                self.reset_coverage_alerts(txn, customer_id)?;
            }
            if !settings.collects_host_evidence() {
                Self::delete_row(txn, &self.host_status, &customer_key(customer_id))?;
            }
            self.put_settings(txn, customer_id, &settings)?;
            let host_state = DaiObservationKind::HostState;
            if settings.is_kind_enabled(host_state) && !stored.is_kind_enabled(host_state) {
                self.confirm_controllers(txn, customer_id, &settings, now)?;
            }
            self.forget_switched_off(txn, customer_id, &settings, now)?;
            Ok(settings)
        })
    }

    // ---- Sites ----

    /// Returns the customer's sites as `txn` sees them, in token order.
    fn sites_in(&self, txn: &(impl DaiRead + ?Sized), customer_id: u32) -> Result<Vec<DaiSite>> {
        Self::scan(&self.sites, txn, &customer_key(customer_id))?
            .into_iter()
            .map(|(key, value)| decode_site(&key, &value).map(|(_, site)| site))
            .collect()
    }

    fn put_site(&self, txn: &Txn<'_>, customer_id: u32, site: &DaiSite) -> Result<()> {
        let value = SiteValue {
            name: site.name.clone(),
            sensors: site.sensors.clone(),
            channels: site.channels.clone(),
            is_default: site.is_default,
        };
        txn.put_cf(
            self.sites.cf,
            site_key(customer_id, &site.token),
            super::serialize(&value)?,
        )
        .context("cannot write DAI site")
    }

    /// Creates the customer's default site within `txn` if `sites`, the
    /// customer's sites as `txn` sees them, has none, adds it to `sites`, and
    /// returns its token.
    fn ensure_default_site_in(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        sites: &mut Vec<DaiSite>,
    ) -> Result<String> {
        if let Some(site) = sites.iter().find(|site| site.is_default) {
            return Ok(site.token.clone());
        }
        let site = new_site(sites, true);
        let token = site.token.clone();
        self.put_site(txn, customer_id, &site)?;
        sites.push(site);
        sites.sort_unstable_by(|a, b| a.token.cmp(&b.token));
        Ok(token)
    }

    /// Creates the customer's default site if it has none, and returns its
    /// token.
    pub(crate) fn ensure_default_site(&self, customer_id: u32) -> Result<String> {
        self.write(|txn| {
            self.lock_customer(txn, customer_id)?;
            let mut sites = self.sites_in(txn, customer_id)?;
            self.ensure_default_site_in(txn, customer_id, &mut sites)
        })
    }

    /// Returns the customer's stored sites, in token order.
    pub(crate) fn sites(&self, customer_id: u32) -> Result<Vec<DaiSite>> {
        self.read(|txn| self.sites_in(txn, customer_id))
    }

    /// Returns the customer's site `token`, or `None` if it has none.
    pub(crate) fn site(&self, customer_id: u32, token: &str) -> Result<Option<DaiSite>> {
        self.read(|txn| {
            txn.get_cf(self.sites.cf, site_key(customer_id, token))
                .context("cannot read DAI site")?
                .map(|value| decode_site(&site_key(customer_id, token), &value).map(|(_, s)| s))
                .transpose()
        })
    }

    /// Creates a site at the time `clock` gives and returns its token.
    pub(crate) fn create_site(
        &self,
        customer_id: u32,
        name: &str,
        sensors: &[String],
        channels: &[ChannelMember],
        clock: &dyn Clock,
    ) -> Result<String> {
        let update = DaiSiteUpdate {
            name: Some(name),
            sensors: Some(sensors),
            channels: Some(channels),
        };
        self.write_sites(customer_id, |txn| {
            self.write_site(txn, customer_id, None, &update, clock)
        })
    }

    /// Updates site `token` at the time `clock` gives.
    pub(crate) fn update_site(
        &self,
        customer_id: u32,
        token: &str,
        update: &DaiSiteUpdate<'_>,
        clock: &dyn Clock,
    ) -> Result<()> {
        self.write_sites(customer_id, |txn| {
            self.write_site(txn, customer_id, Some(token), update, clock)
                .map(|_| ())
        })
    }

    /// Returns what creating a site, or updating site `token`, with `update`
    /// would do to the policies of the customer, and writes nothing.
    ///
    /// It judges as [`write_site`](Self::write_site) does. The guard is not
    /// taken but compared before and after, and the read is repeated if it
    /// changed, so what it returns, a refusal included, is of one state.
    pub(crate) fn check_site_write(
        &self,
        customer_id: u32,
        token: Option<&str>,
        update: &DaiSiteUpdate<'_>,
    ) -> Result<DaiSiteWriteCheck> {
        crate::util::retry_on_contention(|| {
            let guard = self.guard_row(customer_id)?;
            let checked = self.read(|txn| {
                let mut before = self.sites_in(txn, customer_id)?;
                if !before.iter().any(|site| site.is_default) {
                    before.push(new_site(&before, true));
                }
                self.plan_site_write(txn, customer_id, token, update, &before)
            });
            #[cfg(test)]
            run_after_checks_hook(self.db);
            self.check_guard_unchanged(customer_id, guard.as_ref())?;
            let plan = checked?;
            let created = token.is_none().then_some(plan.token.as_str());
            Ok(plan.effects.into_check(created))
        })
    }

    /// Creates a site, or updates site `token`, within `txn` at the time
    /// `clock` gives once the guard is read, and returns its token.
    ///
    /// The policies of the customer whose records the write moves to another
    /// site get that site, from the time the new assignment takes effect.
    fn write_site(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        token: Option<&str>,
        update: &DaiSiteUpdate<'_>,
        clock: &dyn Clock,
    ) -> Result<String> {
        self.lock_customer(txn, customer_id)?;
        let now = clock.now()?;
        let mut before = self.sites_in(txn, customer_id)?;
        self.ensure_default_site_in(txn, customer_id, &mut before)?;
        let SiteWritePlan {
            token,
            after,
            effects,
        } = self.plan_site_write(txn, customer_id, token, update, &before)?;
        #[cfg(test)]
        run_after_checks_hook(self.db);
        if !effects.blocking.is_empty() {
            return Err(DaiConfigError::PoliciesLoseSensors {
                policies: effects.blocking,
            }
            .into());
        }

        let effective = next_boundary(now)?;
        self.schedule_changes(txn, customer_id, &before, &after, effective)?;
        let policies = self.policies()?;
        for (id, _, site) in &effects.following {
            policies.move_in_transaction(txn, *id, site, effective)?;
        }
        let sensors = self.customer_sensors(txn, customer_id, &before, &after)?;
        self.bump_epochs(txn, &sensors)?;
        for site in after.iter().filter(|site| !before.contains(site)) {
            self.put_site(txn, customer_id, site)?;
        }
        #[cfg(test)]
        run_before_commit_hook(self.db);
        Ok(token)
    }

    /// Checks the creation of a site, or the update of site `token`, as `txn`
    /// sees the state, and returns what it leaves, writing nothing. `before`
    /// is the customer's sites, the default site among them.
    ///
    /// The sensors and channels `update` gives leave the other sites.
    fn plan_site_write(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        token: Option<&str>,
        update: &DaiSiteUpdate<'_>,
        before: &[DaiSite],
    ) -> Result<SiteWritePlan> {
        let mut site = match token {
            None => new_site(before, false),
            Some(token) => before
                .iter()
                .find(|site| site.token == token)
                .cloned()
                .ok_or_else(|| DaiConfigError::SiteNotFound {
                    token: token.to_string(),
                })?,
        };
        if site.is_default && (update.name.is_some() || update.sensors.is_some()) {
            return Err(DaiConfigError::DefaultSiteFixed { token: site.token }.into());
        }

        let mut others: Vec<DaiSite> = before
            .iter()
            .filter(|other| other.token != site.token)
            .cloned()
            .collect();
        if let Some(name) = update.name {
            check_site_name(name)?;
            if others.iter().any(|other| other.name == name) {
                return Err(DaiConfigError::DuplicateSiteName {
                    name: name.to_string(),
                }
                .into());
            }
            site.name = name.to_string();
        }
        if let Some(sensors) = update.sensors {
            let given = self.check_site_sensors(txn, customer_id, sensors)?;
            for other in &mut others {
                other
                    .sensors
                    .retain(|sensor| !given.contains(sensor.as_str()));
            }
            site.sensors = sensors.to_vec();
        }
        if let Some(channels) = update.channels {
            let given = self.check_site_channels(txn, customer_id, channels)?;
            for other in &mut others {
                other.channels.retain(|channel| !given.contains(channel));
            }
            site.channels = channels.to_vec();
        }

        let token = site.token.clone();
        let mut after = others;
        after.push(site);

        let effects = self.policy_effects(txn, customer_id, before, &after)?;
        Ok(SiteWritePlan {
            token,
            after,
            effects,
        })
    }

    /// Checks the sensors a site is to list, and returns them as a set.
    fn check_site_sensors<'s>(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        sensors: &'s [String],
    ) -> Result<HashSet<&'s str>> {
        let nodes = self.nodes()?;
        let mut seen = HashSet::with_capacity(sensors.len());
        for sensor in sensors {
            if !seen.insert(sensor.as_str()) {
                return Err(DaiConfigError::DuplicateSensor {
                    sensor: sensor.clone(),
                }
                .into());
            }
            if !nodes.is_sensor_name_in_transaction(txn, customer_id, sensor)? {
                return Err(DaiConfigError::NotSensorOfCustomer {
                    sensor: sensor.clone(),
                }
                .into());
            }
        }
        Ok(seen)
    }

    /// Checks the channels a site is to list, and returns them as a set.
    fn check_site_channels<'s>(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        channels: &'s [ChannelMember],
    ) -> Result<HashSet<&'s ChannelMember>> {
        let nodes = self.nodes()?;
        let mut seen = HashSet::with_capacity(channels.len());
        // One sensor can have many channels, and each check scans the nodes.
        let mut sensors = HashSet::new();
        for channel in channels {
            let refusal = if channel.input_port.is_empty() {
                Some(DaiConfigError::EmptyChannelInputPort {
                    channel: channel.clone(),
                })
            } else if !channel.has_valid_vlan() {
                Some(DaiConfigError::ChannelVlanOutOfRange {
                    channel: channel.clone(),
                })
            } else if !seen.insert(channel) {
                Some(DaiConfigError::DuplicateChannel {
                    channel: channel.clone(),
                })
            } else if sensors.insert(channel.sensor.as_str())
                && !nodes.is_sensor_name_in_transaction(txn, customer_id, &channel.sensor)?
            {
                Some(DaiConfigError::ChannelNotOfCustomer {
                    channel: channel.clone(),
                })
            } else {
                None
            };
            if let Some(refusal) = refusal {
                return Err(refusal.into());
            }
        }
        Ok(seen)
    }

    /// Removes site `token` at the time `clock` gives.
    pub(crate) fn remove_site(
        &self,
        customer_id: u32,
        token: &str,
        clock: &dyn Clock,
    ) -> Result<()> {
        self.write_sites(customer_id, |txn| {
            self.lock_customer(txn, customer_id)?;
            let now = clock.now()?;
            let mut before = self.sites_in(txn, customer_id)?;
            self.ensure_default_site_in(txn, customer_id, &mut before)?;
            let Some(site) = before.iter().find(|site| site.token == token) else {
                return Err(DaiConfigError::SiteNotFound {
                    token: token.to_string(),
                }
                .into());
            };
            if site.is_default {
                return Err(DaiConfigError::DefaultSiteFixed {
                    token: token.to_string(),
                }
                .into());
            }
            if !site.sensors.is_empty() {
                return Err(DaiConfigError::SiteHasSensors {
                    token: token.to_string(),
                }
                .into());
            }
            if !site.channels.is_empty() {
                return Err(DaiConfigError::SiteHasChannels {
                    token: token.to_string(),
                }
                .into());
            }
            if self
                .relay_entries(txn, customer_id)?
                .iter()
                .any(|entry| entry.site == token)
            {
                return Err(DaiConfigError::SiteInRelayTable {
                    token: token.to_string(),
                }
                .into());
            }
            if self
                .network_sites_in(txn, customer_id)?
                .rows
                .iter()
                .any(|row| row.site == token)
            {
                return Err(DaiConfigError::SiteInNetworkTable {
                    token: token.to_string(),
                }
                .into());
            }
            if self
                .shared_entries(txn, customer_id)?
                .iter()
                .any(|entry| entry.site == token)
            {
                return Err(DaiConfigError::SiteHasSharedIps {
                    token: token.to_string(),
                }
                .into());
            }
            if self.site_still_assigned(txn, customer_id, token, now)? {
                return Err(DaiConfigError::SiteStillAssigned {
                    token: token.to_string(),
                }
                .into());
            }
            let policies = self.policies_of_site(txn, customer_id, token, now)?;
            if !policies.is_empty() {
                return Err(DaiConfigError::SiteHasPolicies {
                    token: token.to_string(),
                    policies,
                }
                .into());
            }
            let after: Vec<DaiSite> = before
                .iter()
                .filter(|site| site.token != token)
                .cloned()
                .collect();
            let sensors = self.customer_sensors(txn, customer_id, &before, &after)?;
            self.bump_epochs(txn, &sensors)?;
            #[cfg(test)]
            run_after_checks_hook(self.db);
            Self::delete_row(txn, &self.active_query_sites, &site_key(customer_id, token))?;
            Self::delete_row(txn, &self.coverage_state, &site_key(customer_id, token))?;
            txn.delete_cf(self.sites.cf, site_key(customer_id, token))
                .context("cannot delete DAI site")
        })
    }

    /// Returns whether the assignment in effect at `now`, or one scheduled
    /// after it, puts a sensor or a channel in the customer's site `token`.
    fn site_still_assigned(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        token: &str,
        now: i64,
    ) -> Result<bool> {
        // Whether the latest row at or before `now` naming the customer puts
        // the sensor or a channel of it in the site, per sensor.
        let mut in_effect: BTreeMap<String, bool> = BTreeMap::new();
        for (key, value) in Self::scan(&self.sensor_sites, txn, &[])? {
            let (sensor, effective, customer) = decode_sensor_site_key(&key)?;
            if customer != customer_id {
                continue;
            }
            let row: SensorSite = super::deserialize(&value)?;
            let is_assigned = row.sites().any(|site| site == token);
            if effective > now {
                if is_assigned {
                    return Ok(true);
                }
            } else {
                in_effect.insert(sensor, is_assigned);
            }
        }
        Ok(in_effect.into_values().any(|is_assigned| is_assigned))
    }

    // ---- Sensor site history ----

    /// Writes, within `txn`, a `dai sensor site history` row effective at
    /// `effective`, the first 5-minute boundary after the write, for each sensor
    /// whose assignment, its own site and those of its listed channels, in
    /// `before` is not that in `after`, replacing a row of the customer
    /// scheduled at that boundary.
    fn schedule_changes(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        before: &[DaiSite],
        after: &[DaiSite],
        effective: i64,
    ) -> Result<()> {
        let old = Assignment::new(before);
        let new = Assignment::new(after);
        let sensors: BTreeSet<&str> = old.sensors().chain(new.sensors()).collect();
        for sensor in sensors {
            let row = new.of(sensor);
            if old.of(sensor) == row {
                continue;
            }
            txn.put_cf(
                self.sensor_sites.cf,
                sensor_site_key(sensor, effective, customer_id),
                super::serialize(&row)?,
            )
            .context("cannot write DAI sensor site")?;
        }
        Ok(())
    }

    /// Returns the `dai sensor site history` rows of `sensor` of the customer
    /// as `reader` sees them, each with its effective time, in time order.
    fn sensor_history(
        &self,
        reader: &(impl DaiRead + ?Sized),
        customer_id: u32,
        sensor: &str,
    ) -> Result<Vec<(i64, SensorSite)>> {
        let mut history = Vec::new();
        for (key, value) in Self::scan(&self.sensor_sites, reader, &sensor_key(sensor))? {
            let (_, effective, customer) = decode_sensor_site_key(&key)?;
            if customer == customer_id {
                history.push((effective, super::deserialize(&value)?));
            }
        }
        Ok(history)
    }

    /// Returns the assignment of `sensor` at the time `time` from its history
    /// rows of the customer, or `None` if it has none at or before `time`.
    fn history_site(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        sensor: &str,
        time: i64,
    ) -> Result<Option<SensorSite>> {
        Ok(self
            .sensor_history(txn, customer_id, sensor)?
            .into_iter()
            .take_while(|(effective, _)| *effective <= time)
            .last()
            .map(|(_, row)| row))
    }

    /// Returns the assignment of `sensor` in the customer's network at the time
    /// `time`, as `txn` sees it: that of its history, or the default site for the
    /// sensor and all its channels if it has none at or before `time`. Returns
    /// `None` if the customer has no default site either.
    fn assignment_at(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        sensor: &str,
        time: i64,
    ) -> Result<Option<SensorSite>> {
        match self.history_site(txn, customer_id, sensor, time)? {
            Some(row) => Ok(Some(row)),
            None => Ok(self
                .default_site_in(txn, customer_id)?
                .map(|site| sensor_only(&site))),
        }
    }

    /// Returns the site token of `sensor` in the customer's network at the
    /// time `time`, or `None` if the customer has no default site.
    pub(crate) fn sensor_site(
        &self,
        customer_id: u32,
        sensor: &str,
        time: i64,
    ) -> Result<Option<String>> {
        self.read(|txn| {
            Ok(self
                .assignment_at(txn, customer_id, sensor, time)?
                .map(|assignment| assignment.site))
        })
    }

    /// Returns the site token of the channel of `sensor`, `input_port` and
    /// `channel_vlan` in the customer's network at the time `time`, or `None`
    /// if neither a history row nor a default site gives one.
    pub(crate) fn channel_site(
        &self,
        customer_id: u32,
        sensor: &str,
        input_port: &str,
        channel_vlan: Option<u16>,
        time: i64,
    ) -> Result<Option<String>> {
        self.read(|txn| {
            Ok(self
                .assignment_at(txn, customer_id, sensor, time)?
                .map(|assignment| {
                    assignment
                        .channel_site(input_port, channel_vlan)
                        .to_string()
                }))
        })
    }

    /// Returns the token of the customer's default site as `txn` sees it, or
    /// `None` if it has none.
    fn default_site_in(&self, txn: &Txn<'_>, customer_id: u32) -> Result<Option<String>> {
        Ok(self
            .sites_in(txn, customer_id)?
            .into_iter()
            .find(|site| site.is_default)
            .map(|site| site.token))
    }

    // ---- Relay site table ----

    /// Returns the customer's relay entries as `txn` sees them, in key order.
    fn relay_entries(&self, txn: &Txn<'_>, customer_id: u32) -> Result<Vec<DaiRelaySite>> {
        Self::scan(&self.relay_sites, txn, &customer_key(customer_id))?
            .into_iter()
            .map(|(key, value)| decode_relay(&key, &value))
            .collect()
    }

    /// Returns the customer's relay site table and its revision.
    ///
    /// Both are read from one snapshot of the database: the store's
    /// transactions take none, so two reads through one could see a
    /// replacement committed between them, and return the old entries with
    /// the new revision, a revision a caller could then pass to overwrite
    /// the replacement it never saw.
    pub(crate) fn relay_sites(&self, customer_id: u32) -> Result<DaiRelaySites> {
        let snapshot = self.db.snapshot();
        let prefix = customer_key(customer_id);
        let mut opts = rocksdb::ReadOptions::default();
        opts.set_iterate_range(rocksdb::PrefixRange(prefix.as_slice()));
        let entries = snapshot
            .iterator_cf_opt(self.relay_sites.cf, opts, IteratorMode::Start)
            .map(|entry| {
                let (key, value) = entry.context("cannot read DAI relay sites")?;
                decode_relay(&key, &value)
            })
            .collect::<Result<Vec<_>>>()?;
        #[cfg(test)]
        run_relay_read_hook(self.db);
        let revision = snapshot
            .get_cf(self.settings.cf, &prefix)
            .context("cannot read DAI customer settings")?
            .map(|value| super::deserialize::<DaiSettings>(&value))
            .transpose()?
            .unwrap_or_default()
            .relay_revision;
        Ok(DaiRelaySites { entries, revision })
    }

    /// Replaces the customer's relay site table, given the expected relay
    /// revision, and returns the new revision.
    pub(crate) fn replace_relay_sites(
        &self,
        customer_id: u32,
        expected_revision: u64,
        entries: &[DaiRelaySite],
    ) -> Result<u64> {
        self.write(|txn| {
            self.lock_customer(txn, customer_id)?;
            let mut settings = self.stored_settings(txn, customer_id)?.unwrap_or_default();
            if settings.relay_revision != expected_revision {
                return Err(DaiConfigError::StaleRevision {
                    stored: settings.relay_revision,
                }
                .into());
            }
            let sites = self.sites_in(txn, customer_id)?;
            let mut seen = BTreeSet::new();
            for entry in entries {
                if entry.giaddr.is_unspecified() {
                    return Err(DaiConfigError::UnspecifiedGiaddr {
                        dhcp_server: entry.dhcp_server,
                    }
                    .into());
                }
                if !seen.insert((entry.dhcp_server, entry.giaddr)) {
                    return Err(DaiConfigError::DuplicateRelayEntry {
                        dhcp_server: entry.dhcp_server,
                        giaddr: entry.giaddr,
                    }
                    .into());
                }
                if !sites.iter().any(|site| site.token == entry.site) {
                    return Err(DaiConfigError::UnknownRelaySite {
                        site: entry.site.clone(),
                    }
                    .into());
                }
            }
            for (key, _) in Self::scan(&self.relay_sites, txn, &customer_key(customer_id))? {
                txn.delete_cf(self.relay_sites.cf, key)
                    .context("cannot delete DAI relay site")?;
            }
            for entry in entries {
                txn.put_cf(
                    self.relay_sites.cf,
                    relay_key(customer_id, entry.dhcp_server, entry.giaddr),
                    super::serialize(&entry.site)?,
                )
                .context("cannot write DAI relay site")?;
            }
            settings.relay_revision = settings.relay_revision.wrapping_add(1);
            self.put_settings(txn, customer_id, &settings)?;
            let sensors = self.customer_sensors(txn, customer_id, &sites, &[])?;
            self.bump_epochs(txn, &sensors)?;
            Ok(settings.relay_revision)
        })
    }

    // ---- Configuration epochs ----

    /// Returns the sensors of the customer: its sensors per the node table,
    /// as `txn` sees it, and every sensor `before` or `after` lists. A sensor
    /// that only a channel names is none of them.
    fn customer_sensors(
        &self,
        txn: &Txn<'_>,
        customer_id: u32,
        before: &[DaiSite],
        after: &[DaiSite],
    ) -> Result<BTreeSet<String>> {
        let mut sensors: BTreeSet<String> = self
            .nodes()?
            .sensor_names_in_transaction(txn)?
            .into_iter()
            .filter_map(|(customer, name)| (customer == customer_id).then_some(name))
            .collect();
        for site in before.iter().chain(after) {
            sensors.extend(site.sensors.iter().cloned());
        }
        Ok(sensors)
    }

    /// Returns the state of `sensor` as `txn` sees it, read for update.
    fn sensor_state_for_update(&self, txn: &Txn<'_>, sensor: &str) -> Result<SensorState> {
        Ok(txn
            .get_for_update_cf(self.sensor_state.cf, sensor_key(sensor), EXCLUSIVE)
            .context("cannot read DAI sensor state")?
            .map(|value| super::deserialize(&value))
            .transpose()?
            .unwrap_or_default())
    }

    fn put_sensor_state(&self, txn: &Txn<'_>, sensor: &str, state: &SensorState) -> Result<()> {
        txn.put_cf(
            self.sensor_state.cf,
            sensor_key(sensor),
            super::serialize(state)?,
        )
        .context("cannot write DAI sensor state")
    }

    /// Increments, within `txn`, the configuration epoch of every sensor of
    /// `sensors`.
    fn bump_epochs(&self, txn: &Txn<'_>, sensors: &BTreeSet<String>) -> Result<()> {
        for sensor in sensors {
            let mut state = self.sensor_state_for_update(txn, sensor)?;
            state.epoch = state.epoch.wrapping_add(1);
            self.put_sensor_state(txn, sensor, &state)?;
        }
        Ok(())
    }

    /// Returns the configuration epoch of `sensor`.
    pub(crate) fn config_epoch(&self, sensor: &str) -> Result<u64> {
        self.read(|txn| {
            Ok(txn
                .get_cf(self.sensor_state.cf, sensor_key(sensor))
                .context("cannot read DAI sensor state")?
                .map(|value| super::deserialize::<SensorState>(&value))
                .transpose()?
                .unwrap_or_default()
                .epoch)
        })
    }

    /// Records the configuration content hash of `sensor`, incrementing its
    /// configuration epoch if the hash is not the stored one, and returns
    /// the epoch.
    pub(crate) fn record_config_hash(&self, sensor: &str, hash: &[u8]) -> Result<u64> {
        self.write(|txn| {
            let mut state = self.sensor_state_for_update(txn, sensor)?;
            if state.config_hash.as_deref() != Some(hash) {
                state.config_hash = Some(hash.to_vec());
                state.epoch = state.epoch.wrapping_add(1);
                self.put_sensor_state(txn, sensor, &state)?;
            }
            Ok(state.epoch)
        })
    }

    // ---- Customer deletion ----

    /// Deletes the customer's rows from the DAI tables, as
    /// [`Store::delete_dai_customer`](crate::Store::delete_dai_customer)
    /// describes.
    pub(crate) fn delete_customer(&self, customer_id: u32, sensors: &[String]) -> Result<()> {
        let names = self.deletion_names(customer_id, sensors)?;
        self.delete_observation_rows(customer_id, &names)?;
        self.delete_sensor_rows(customer_id, &names)?;
        self.delete_customer_observation_rows(customer_id)?;
        self.delete_customer_device_rows(customer_id)?;
        self.delete_active_query_customer(customer_id)?;
        self.delete_prefix(&self.coverage_daily, &customer_key(customer_id))?;
        self.delete_prefix(&self.coverage_state, &customer_key(customer_id))?;
        self.delete_customer_rows(customer_id)?;
        // Nothing but an import creates a device from nothing once the DAI
        // settings are gone, but an operator can still split and merge those
        // left. This ends that, so it comes before the other tables a split or
        // a merge writes.
        self.delete_remaining_device_rows(customer_id)?;
        // Applying host observations creates no account and no session once the DAI
        // settings are gone.
        self.delete_customer_account_rows(customer_id)?;
        // Nothing stores host evidence once the DAI settings are gone.
        self.delete_customer_host_rows(customer_id)?;
        // Nor does anything store or process an endpoint's report then. An
        // approval still stores a VDI state, but a deletion job refuses it.
        self.delete_customer_endpoint_rows(customer_id)?;
        // Nor does the store of a detection event add a port once they are gone.
        self.delete_prefix(&self.host_port_alerts, &customer_key(customer_id))?;
        // Nor does a store or the move of a sensor add a gap then, nor a store a cut
        // slot.
        self.delete_sensor_gap_rows(customer_id)?;
        self.delete_cut_slot_rows(customer_id)?;
        // An evaluation of the checks stops once the DAI settings are gone,
        // so none adds a row after this.
        self.delete_customer_checks(customer_id)
    }

    /// Returns the sensor names a deletion of the customer owns: `sensors`, the
    /// names the customer's sites list, those the channels of its sites name and
    /// the customer's sensors per the node table, less the names that are another
    /// customer's now: by the node table or, if no node gives the name, by the
    /// latest entry of its history.
    fn deletion_names(&self, customer_id: u32, sensors: &[String]) -> Result<BTreeSet<String>> {
        let snapshot = self.db.snapshot();
        let mut names: BTreeSet<String> = sensors.iter().cloned().collect();
        for site in self.sites_in(&snapshot, customer_id)? {
            names.extend(site.sensors);
            names.extend(site.channels.into_iter().map(|channel| channel.sensor));
        }
        let given = self.nodes()?.sensor_names_in_snapshot(&snapshot)?;
        let mut of_others = BTreeSet::new();
        for (customer, name) in &given {
            if *customer == customer_id {
                names.insert(name.clone());
            } else {
                of_others.insert(name.clone());
            }
        }
        let owners = self.sensor_owners_in(&snapshot, given)?;
        names.retain(|name| !of_others.contains(name) && !owners.is_of_another(name, customer_id));
        Ok(names)
    }

    /// Deletes, in one transaction, every `dai sensor site history` row of the
    /// customer, and the `dai sensor state` rows of `names`.
    fn delete_sensor_rows(&self, customer_id: u32, names: &BTreeSet<String>) -> Result<()> {
        self.write(|txn| {
            for (key, _) in Self::scan(&self.sensor_sites, txn, &[])? {
                let (_, _, customer) = decode_sensor_site_key(&key)?;
                if customer == customer_id {
                    txn.delete_cf(self.sensor_sites.cf, key)
                        .context("cannot delete DAI sensor site")?;
                }
            }
            for name in names {
                txn.delete_cf(self.sensor_state.cf, sensor_key(name))
                    .context("cannot delete DAI sensor state")?;
            }
            Ok(())
        })
    }

    /// Deletes, in one transaction, the customer's settings, check settings,
    /// sites, relay site table, network-to-site table with its revision, shared
    /// IPs with their candidates, duplicate candidates, site policy guard and
    /// recompute progress, and the coverage and change feed rows an evaluation
    /// wrote since the earlier transactions of the deletion removed them.
    ///
    /// A coverage evaluation, like a run that finds duplicate candidates,
    /// increments the guard this reads for update, so one that commits during
    /// this transaction makes it conflict, and one that would commit after it
    /// finds the guard changed and then no settings. An evaluation of the
    /// checks does not take the guard, and a store of observations only reads it: one
    /// that commits during this transaction can leave a change, which the next step of
    /// the deletion removes with the rest of the device tables, and one that would
    /// commit after it finds no settings.
    fn delete_customer_rows(&self, customer_id: u32) -> Result<()> {
        self.write(|txn| {
            let key = customer_key(customer_id);
            txn.get_for_update_cf(self.guard.cf, &key, EXCLUSIVE)
                .context("cannot read the DAI site policy guard")?;
            for map in [
                &self.sites,
                &self.relay_sites,
                &self.network_sites,
                &self.ip_os_families,
                &self.shared_ip_candidates,
                &self.duplicate_candidates,
                &self.shared_ips,
                &self.shared_ip_history,
                &self.coverage_daily,
                &self.coverage_state,
                &self.change_feed,
                &self.change_feed_heads,
            ] {
                for (key, _) in Self::scan(map, txn, &key)? {
                    txn.delete_cf(map.cf, key)
                        .context("cannot delete DAI configuration")?;
                }
            }
            txn.delete_cf(self.settings.cf, &key)
                .context("cannot delete DAI customer settings")?;
            Self::delete_row(txn, &self.check_settings, &key)?;
            self.remove_recompute(txn, customer_id)?;
            txn.delete_cf(self.guard.cf, &key)
                .context("cannot delete the DAI site policy guard")?;
            #[cfg(test)]
            run_before_commit_hook(self.db);
            Ok(())
        })
    }
}

/// What the creation or the update of a site leaves.
struct SiteWritePlan {
    /// The token of the site.
    token: String,
    /// The customer's sites after the write.
    after: Vec<DaiSite>,
    /// What the write does to the policies of the customer.
    effects: policy_site::PolicyEffects,
}

/// Checks the ranges of a settings update.
fn check_settings(update: &DaiSettingsUpdate) -> Result<(), DaiConfigError> {
    let field = if update.inactivity_multiplier < 1 {
        Some("inactivity_multiplier")
    } else if update.no_lease_inactivity_secs < 1 {
        Some("no_lease_inactivity_secs")
    } else if update.evidence_aging_secs < 1 {
        Some("evidence_aging_secs")
    } else if update.kerberos_preauth_realms.iter().any(String::is_empty) {
        Some("kerberos_preauth_realms")
    } else if update
        .coverage_alert_percent
        .is_some_and(|percent| percent > coverage::MAX_PERCENT)
    {
        Some("coverage_alert_percent")
    } else if update
        .history_retention_days
        .is_some_and(|days| !HISTORY_RETENTION_DAYS.contains(&days))
    {
        Some("history_retention_days")
    } else if !valid_kind_list(&update.observation_kinds, &SETTABLE_KINDS) {
        Some("observation_kinds")
    } else if update
        .host_kinds
        .as_ref()
        .is_some_and(|kinds| !valid_kind_list(kinds, &HOST_KINDS))
    {
        Some("host_kinds")
    } else {
        None
    };
    field.map_or(Ok(()), |field| {
        Err(DaiConfigError::InvalidSettings { field })
    })
}

/// Reads the stored settings of the settable observation kinds, and returns that of
/// every one in the order of their numbers: one the stored settings lack, as it was
/// added after they were written, is off and has no enable time.
fn all_settable_kinds<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<DaiObservationKindSetting>, D::Error> {
    let stored = Vec::<DaiObservationKindSetting>::deserialize(deserializer)?;
    Ok(SETTABLE_KINDS
        .into_iter()
        .map(|kind| {
            stored
                .iter()
                .find(|setting| setting.kind == kind)
                .cloned()
                .unwrap_or(DaiObservationKindSetting {
                    kind,
                    enabled: false,
                    enabled_at: None,
                })
        })
        .collect())
}

/// Returns whether `kinds` lists only kinds of `settable`, each at most once.
fn valid_kind_list(kinds: &[DaiObservationKind], settable: &[DaiObservationKind]) -> bool {
    let mut seen = BTreeSet::new();
    kinds
        .iter()
        .all(|kind| settable.contains(kind) && seen.insert(*kind))
}

/// Returns the kinds `settable` of settings `stored` after a write at `now`
/// that has the kinds `enabled` of them on: a kind the write turns on gets
/// `now` as its enable time, a kind left on keeps its own, and a kind off has
/// none.
fn updated_kinds(
    stored: &DaiSettings,
    settable: &[DaiObservationKind],
    enabled: &[DaiObservationKind],
    now: i64,
) -> Vec<DaiObservationKindSetting> {
    settable
        .iter()
        .map(|&kind| {
            let on = enabled.contains(&kind);
            let enabled_at = if !on {
                None
            } else if stored.is_kind_enabled(kind) {
                stored
                    .kind_setting(kind)
                    .and_then(|setting| setting.enabled_at)
            } else {
                Some(now)
            };
            DaiObservationKindSetting {
                kind,
                enabled: on,
                enabled_at,
            }
        })
        .collect()
}

/// Checks the display name of a site other than the default site.
fn check_site_name(name: &str) -> Result<(), DaiConfigError> {
    if name.is_empty() || name.contains(FORBIDDEN_SITE_NAME_CHARS) {
        return Err(DaiConfigError::InvalidSiteName {
            name: name.to_string(),
        });
    }
    Ok(())
}

/// Returns the assignment of a sensor in `site` without listed channels.
fn sensor_only(site: &str) -> SensorSite {
    SensorSite {
        site: site.to_string(),
        channels: Vec::new(),
    }
}

/// Returns an update that gives a site its name and sensors, and leaves its
/// channels as they are.
#[cfg(test)]
fn site_update<'a>(name: &'a str, sensors: &'a [String]) -> DaiSiteUpdate<'a> {
    DaiSiteUpdate {
        name: Some(name),
        sensors: Some(sensors),
        channels: None,
    }
}

#[cfg(test)]
mod apply_tests;
#[cfg(test)]
mod observation_tests;
#[cfg(test)]
mod range_tests;
#[cfg(test)]
mod tests;
