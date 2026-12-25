//! The identifier hash of an observation and the network digest of a
//! customer, as `review-protocol` defines them.
//!
//! Both are computed over the bincode 2 `config::standard()` serde encoding
//! of a value, the encoding of every request of the protocol, and SHA-256.

use anyhow::{Context, Result};
use aws_lc_rs::digest;
use review_protocol::types::{
    DaiHostObservationBody, DaiHostSession, DaiObservationBody, HostNetworkGroup as ProtocolGroup,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{HostNetworkGroup, OwnedNetworkSet};

/// The number of bytes of an identifier hash.
pub(super) const IDENTIFIER_HASH_LEN: usize = 16;
/// The number of bytes of a network digest.
const DIGEST_LEN: usize = 8;

/// The networks of a customer as device identification hands them to an
/// agent, with their digest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DaiNetworks {
    /// The customer's internal addresses, the
    /// [`OwnedNetworkSet::internal_group`] of its networks: those whose
    /// narrowest containing network is an `Intranet` or `Gateway` network.
    pub internal: ProtocolGroup,
    /// All of the customer's networks, of any kind, merged into one group.
    pub registered: ProtocolGroup,
    /// The network digest of `(internal, registered)`.
    pub digest: u64,
}

/// Returns the networks of a customer, `networks` being its
/// `customer networks` row or `None` if it has none, as device
/// identification hands them to an agent, with their network digest.
///
/// `internal` is [`OwnedNetworkSet::internal_group`]: the addresses whose
/// narrowest containing network is an `Intranet` or `Gateway` network, with
/// no `Extranet` network containing them as narrowly. It keeps every entry
/// of an `Intranet` or `Gateway` network that holds no other address, and
/// adds the internal addresses of the rest as ranges, so a set in which no
/// `Extranet` entry overlaps an `Intranet` or `Gateway` entry gives the
/// merge of its `Intranet` and `Gateway` networks. `registered` merges all
/// networks, of any kind. Each list inside both
/// groups is sorted ascending (`hosts` and `networks` by their `Ord`,
/// `ip_ranges` by `(start, end)`) and has no duplicates. The digest is the
/// first 8 bytes of SHA-256, read as a little-endian `u64`, over the bincode 2
/// `config::standard()` serde encoding of `(internal, registered)`, the rule
/// `review-protocol` documents for `network_digest`. It depends only on the
/// content of the two groups: not on the order or the names of the networks,
/// nor on an `Intranet` or `Gateway` network whose entries other networks of
/// those types already hold. An `Extranet` network can change both groups,
/// since an entry it shares with an `Intranet` network leaves that entry's
/// addresses out of `internal`. No row gives two empty groups.
///
/// # Errors
///
/// Returns an error if the groups cannot be encoded.
pub fn dai_network_digest(networks: Option<&OwnedNetworkSet>) -> Result<DaiNetworks> {
    let (internal, registered) = networks.map_or_else(
        || (HostNetworkGroup::default(), HostNetworkGroup::default()),
        |set| (set.internal_group(), set.merged_group()),
    );
    let internal = protocol_group(&internal);
    let registered = protocol_group(&registered);
    let encoded = encode(&(&internal, &registered)).context("cannot encode customer networks")?;
    let sha = digest::digest(&digest::SHA256, &encoded);
    let bytes = sha
        .as_ref()
        .first_chunk::<DIGEST_LEN>()
        .context("a SHA-256 digest is shorter than a network digest")?;
    Ok(DaiNetworks {
        internal,
        registered,
        digest: u64::from_le_bytes(*bytes),
    })
}

/// Returns `group` as the protocol's type. Its lists are already sorted and
/// deduplicated.
fn protocol_group(group: &HostNetworkGroup) -> ProtocolGroup {
    ProtocolGroup {
        hosts: group.hosts().to_vec(),
        networks: group.networks().to_vec(),
        ip_ranges: group.ip_ranges().to_vec(),
    }
}

/// Returns the identifier hash of the reports of `endpoint`: the first 16 bytes
/// of SHA-256 over the encoding of its id.
pub(super) fn endpoint_hash(endpoint: Uuid) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = encode(endpoint.as_bytes()).context("cannot encode an endpoint id")?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an identifier hash")
}

/// Returns the hash that stands for the member of a privileged group with the SID `sid`
/// where the SID itself is not shown: the first 16 bytes of SHA-256 over the encoding
/// of it.
pub(super) fn member_hash(sid: &str) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = encode(&sid).context("cannot encode the SID of a member")?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an identifier hash")
}

/// Returns the identifier hash of the machine account `account` in the log of the
/// domain controller `dc`: the first 16 bytes of SHA-256 over the encoding of the
/// two.
pub(super) fn dc_machine_hash(dc: Uuid, account: &str) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = encode(&(dc.as_bytes(), account))
        .context("cannot encode a machine account of a domain controller")?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an identifier hash")
}

/// Returns the identifier hash of an observation body: the first 16 bytes of
/// SHA-256 over the bincode 2 `config::standard()` serde encoding of the
/// tuple of its identifier fields, in declaration order.
///
/// The identifier fields are `time` through `giaddr` in `DhcpLease`, all
/// but `external_client` in `Service`, and all fields in every other
/// variant. The kind is not part of it.
#[allow(clippy::too_many_lines)] // One arm per body variant, each naming its fields.
pub(super) fn identifier_hash(body: &DaiObservationBody) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = match body {
        DaiObservationBody::DhcpLease {
            time,
            msg,
            ip,
            chaddr,
            xid,
            server_ip,
            server_id,
            giaddr,
            ..
        } => encode(&(time, msg, ip, chaddr, xid, server_ip, server_id, giaddr)),
        DaiObservationBody::DhcpServer {
            server_ip,
            server_id,
        } => encode(&(server_ip, server_id)),
        DaiObservationBody::Kerberos {
            client_ip,
            realm,
            cname,
            sname,
            msg_type,
            accepted,
            preauth,
            error_code,
            server_ip,
        } => encode(&(
            client_ip, realm, cname, sname, msg_type, accepted, preauth, error_code, server_ip,
        )),
        DaiObservationBody::Ntlm {
            ip,
            workstation,
            user,
            domain,
            success,
            server_ip,
        } => encode(&(ip, workstation, user, domain, success, server_ip)),
        DaiObservationBody::Service {
            server_ip,
            port,
            proto,
            ..
        } => encode(&(server_ip, port, proto)),
        DaiObservationBody::SoftwareString {
            ip,
            side,
            source,
            text,
        } => encode(&(ip, side, source, text)),
        DaiObservationBody::DnsName { name, ip, source } => encode(&(name, ip, source)),
        DaiObservationBody::IpActivity { ip, side } => encode(&(ip, side)),
        DaiObservationBody::DhcpFingerprint {
            mac,
            msg,
            param_req_list,
            class_id,
            client_id_type,
            client_arch,
            lease_secs,
            htype,
            hops,
            flags,
            sname,
            file,
            ip_ttl,
            renewing,
        } => encode(&(
            mac,
            msg,
            param_req_list,
            class_id,
            client_id_type,
            client_arch,
            lease_secs,
            htype,
            hops,
            flags,
            sname,
            file,
            ip_ttl,
            renewing,
        )),
        DaiObservationBody::AccountString {
            client_ip,
            server_ip,
            source,
            account,
            success,
        } => encode(&(client_ip, server_ip, source, account, success)),
        DaiObservationBody::MdnsAdvert {
            ip,
            host,
            services,
            txt,
        } => encode(&(ip, host, services, txt)),
        DaiObservationBody::ArpPair {
            mac,
            ip,
            vlan,
            gratuitous,
        } => encode(&(mac, ip, vlan, gratuitous)),
        DaiObservationBody::NeighborDiscovery {
            mac,
            ip,
            vlan,
            claim,
            router,
        } => encode(&(mac, ip, vlan, claim, router)),
        DaiObservationBody::SynFingerprint {
            ip,
            mac,
            ip_ttl,
            df,
            tcp_flags,
            window,
            window_scale,
            mss,
            options,
        } => encode(&(
            ip,
            mac,
            ip_ttl,
            df,
            tcp_flags,
            window,
            window_scale,
            mss,
            options,
        )),
        DaiObservationBody::RadiusSession {
            time,
            status,
            session_id,
            user,
            calling_station_id,
            calling_mac,
            called_station_id,
            framed_ip,
            nas_ip,
            nas_id,
            nas_port,
            nas_port_id,
            nas_port_type,
            server_ip,
        } => encode(&(
            time,
            status,
            session_id,
            user,
            calling_station_id,
            calling_mac,
            called_station_id,
            framed_ip,
            nas_ip,
            nas_id,
            nas_port,
            nas_port_id,
            nas_port_type,
            server_ip,
        )),
        DaiObservationBody::NbnsLlmnrName {
            ip,
            name,
            source,
            suffix,
            unit_id,
        } => encode(&(ip, name, source, suffix, unit_id)),
        DaiObservationBody::SsdpAdvert {
            ip,
            kind,
            usn,
            server,
        } => encode(&(ip, kind, usn, server)),
        DaiObservationBody::Dhcpv6Lease {
            time,
            msg,
            duid,
            duid_type,
            duid_mac,
            iaid,
            ip,
            prefix_len,
            valid_lifetime,
            preferred_lifetime,
            server_duid,
            server_ip,
            link_addr,
        } => encode(&(
            time,
            msg,
            duid,
            duid_type,
            duid_mac,
            iaid,
            ip,
            prefix_len,
            valid_lifetime,
            preferred_lifetime,
            server_duid,
            server_ip,
            link_addr,
        )),
    }
    .context("cannot encode an observation identifier")?;
    let sha = digest::digest(&digest::SHA256, &encoded);
    sha.as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an identifier hash")
}

/// Returns the identifier hash of the "ARP exclusion end" rows an O20 or O37 whose
/// identifier hash is `crossing` writes: the first 16 bytes of SHA-256 over
/// the bincode 2 `config::standard()` serde encoding of a fixed tag and
/// `crossing`, so it is never the identifier hash of an observation body,
/// whose encoding is a tuple of body fields.
pub(super) fn exclusion_end_hash(
    crossing: &[u8; IDENTIFIER_HASH_LEN],
) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    const TAG: &str = "dai arp exclusion end";
    let encoded = encode(&(TAG, crossing))?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an identifier hash")
}

/// Returns the hash that stands for the body of a host observation in its
/// key: the first 16 bytes of SHA-256 over the bincode 2
/// `config::standard()` serde encoding of the whole body.
pub(super) fn host_body_hash(body: &DaiHostObservationBody) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = encode(body)?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than the hash of a host observation body")
}

/// Returns the hash that stands for the number of a logon session in its key:
/// the first 16 bytes of SHA-256 over the bincode 2 `config::standard()` serde
/// encoding of the number.
pub(super) fn session_hash(number: &DaiHostSession) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let encoded = encode(number)?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than the hash of a session number")
}

/// Returns the bincode 2 `config::standard()` serde encoding of `value`.
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(bincode2::serde::encode_to_vec(
        value,
        bincode2::config::standard(),
    )?)
}

/// Hashes a delegated prefix identity independently of renewal metadata.
pub(super) fn prefix_hash(body: &DaiObservationBody) -> Result<[u8; IDENTIFIER_HASH_LEN]> {
    let DaiObservationBody::Dhcpv6Lease {
        duid,
        iaid,
        ip,
        prefix_len,
        ..
    } = body
    else {
        return identifier_hash(body);
    };
    let encoded = encode(&(duid, iaid, ip, prefix_len))?;
    digest::digest(&digest::SHA256, &encoded)
        .as_ref()
        .first_chunk::<IDENTIFIER_HASH_LEN>()
        .copied()
        .context("a SHA-256 digest is shorter than an attribute hash")
}
