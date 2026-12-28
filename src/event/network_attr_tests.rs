//! Tests of the triage attributes of the 21 network raw event kinds.

use std::fmt::{Debug, Display};

use attrievent::attribute::{
    ArpAttr, BootpAttr, ConnAttr, DceRpcAttr, DhcpAttr, DnsAttr, FtpAttr, HttpAttr, IcmpAttr,
    KerberosAttr, LdapAttr, MalformedDnsAttr, MqttAttr, NfsAttr, NtlmAttr, RadiusAttr,
    RawEventAttrKind, RdpAttr, SmbAttr, SmtpAttr, SshAttr, TlsAttr,
};
use bincode::Options;
use review_protocol::types::{RawEventBody, RawEventKind, raw_event};
use serde::Serialize;
use strum::IntoEnumIterator;

use self::Operand::{Bool, SInt, Text, UInt};
use super::{
    fixture::{SENSOR, kind_of, raw_event_event, stored, time},
    network_fixture::{
        FIRST_CHANNEL_VLAN, FIRST_VLAN, INPUT_PORT, NUMBER_FIELDS, body_of, network_bodies,
        origin_mut, unknown_smb_and_dce_rpc,
    },
    triage::{AttrValue, attr_value},
};
use crate::{
    AttrCmpKind::{
        self, CloseRange, Contain, Equal, Greater, GreaterOrEqual, LeftOpenRange, Less,
        LessOrEqual, NotCloseRange, NotContain, NotEqual, NotOpenRange, OpenRange, RightOpenRange,
    },
    PacketAttr, Response, ResponseKind, TriagePolicyInput, ValueKind,
};

/// The number of network raw event kinds.
const NETWORK_KIND_COUNT: usize = 21;

/// The display names of the attributes that read the origin of a body.
const INPUT_PORT_ATTR: &str = "Input Port";
const CHANNEL_VLAN_ATTR: &str = "Channel VLAN";
const VLAN_ATTR: &str = "VLAN";

/// Returns the type and the value of what an attribute reads, the elements
/// of a list joined by `|`.
fn describe(value: &AttrValue<'_>) -> String {
    fn join<T: ToString>(items: &[T]) -> String {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("|")
    }
    match value {
        AttrValue::Addr(value) => format!("addr {value}"),
        AttrValue::Bool(value) => format!("bool {value}"),
        AttrValue::SInt(value) => format!("int {value}"),
        AttrValue::UInt(value) => format!("uint {value}"),
        AttrValue::String(value) => format!("text {value}"),
        AttrValue::VecAddr(items) => format!("addrs {}", join(items)),
        AttrValue::VecBool(items) => format!("bools {}", join(items)),
        AttrValue::VecSInt(items) => format!("ints {}", join(items)),
        AttrValue::VecUInt(items) => format!("uints {}", join(items)),
        AttrValue::VecString(items) => format!("texts {}", join(items)),
        AttrValue::VecRaw(bytes) => format!("raw {bytes:?}"),
        AttrValue::VecRawList(items) => format!("raws {items:?}"),
    }
}

/// Returns what the attribute named `name` reads from `body`.
fn read<'a>(body: &'a RawEventBody, name: &str) -> Option<AttrValue<'a>> {
    let kind = kind_of(body);
    let attr = RawEventAttrKind::from_kind_and_attr_name(&kind, name)
        .unwrap_or_else(|e| panic!("{kind:?} {name}: {e}"));
    attr_value(body, attr)
}

/// Checks that `expected` lists every attribute of `A` once, and that each
/// reads the described value from `body`.
fn check<A>(body: &RawEventBody, expected: &[(A, &str)])
where
    A: IntoEnumIterator + Debug + Display + PartialEq,
{
    let kind = kind_of(body);
    assert_eq!(A::iter().count(), expected.len(), "{kind:?}");
    for attr in A::iter() {
        let (_, want) = expected
            .iter()
            .find(|(listed, _)| *listed == attr)
            .unwrap_or_else(|| panic!("{kind:?} {attr:?} has no expected value"));
        let value = read(body, &attr.to_string()).unwrap_or_else(|| panic!("{kind:?} {attr:?}"));
        assert_eq!(describe(&value), *want, "{kind:?} {attr:?}");
    }
}

/// Runs [`check`] on the body of a network kind, with the values of the
/// attributes the kinds share followed by the given ones.
macro_rules! check_network {
    ($body:expr, $attr:ident, $channel_vlan:expr, $vlan:expr, [$(($own:ident, $want:expr)),* $(,)?]) => {
        check(
            $body,
            &[
                ($attr::SrcAddr, "addr 192.0.2.1"),
                ($attr::SrcPort, "uint 50001"),
                ($attr::DstAddr, "addr 2001:db8::2"),
                ($attr::DstPort, "uint 10002"),
                ($attr::Proto, "uint 6"),
                ($attr::Duration, "int 1234567"),
                ($attr::OrigPkts, "uint 11"),
                ($attr::RespPkts, "uint 12"),
                ($attr::OrigL2Bytes, "uint 1301"),
                ($attr::RespL2Bytes, "uint 1402"),
                ($attr::InputPort, "text 0000:3b:00.0"),
                ($attr::ChannelVlan, $channel_vlan),
                ($attr::Vlan, $vlan),
                $(($attr::$own, $want),)*
            ],
        )
    };
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_attribute_of_every_network_kind_reads_its_field() {
    let bodies = network_bodies();
    assert_eq!(bodies.len(), NETWORK_KIND_COUNT);
    for (body, offset) in bodies.iter().zip(0..) {
        let channel_vlan = &format!("uint {}", FIRST_CHANNEL_VLAN + offset);
        let vlan = &format!("uint {}", FIRST_VLAN + offset);
        match kind_of(body) {
            RawEventKind::Conn => check_network!(
                body,
                ConnAttr,
                channel_vlan,
                vlan,
                [
                    (ConnState, "text SF"),
                    (Service, "text http"),
                    (OrigBytes, "uint 77"),
                    (RespBytes, "uint 295"),
                    (Continued, "bool true"),
                    (OrigMissedBytes, "uint 21"),
                    (RespMissedBytes, "uint 22"),
                ]
            ),
            RawEventKind::Dns => check_network!(
                body,
                DnsAttr,
                channel_vlan,
                vlan,
                [
                    (Query, "text example.com"),
                    (Answer, "texts 192.0.2.80|alias.example.com|one two"),
                    (TransId, "uint 301"),
                    (Rtt, "int 302"),
                    (QClass, "uint 303"),
                    (QType, "uint 304"),
                    (RCode, "uint 305"),
                    (AA, "bool true"),
                    (TC, "bool false"),
                    (RD, "bool true"),
                    (RA, "bool false"),
                    (Ttl, "ints 60|120|180"),
                ]
            ),
            RawEventKind::MalformedDns => check_network!(
                body,
                MalformedDnsAttr,
                channel_vlan,
                vlan,
                [
                    (StartTime, "int 1700000000000000001"),
                    (TransId, "uint 311"),
                    (Flags, "uint 312"),
                    (QuestionCount, "uint 313"),
                    (AnswerCount, "uint 314"),
                    (AuthorityCount, "uint 315"),
                    (AdditionalCount, "uint 316"),
                    (QueryCount, "uint 317"),
                    (RespCount, "uint 318"),
                    (QueryBytes, "uint 319"),
                    (RespBytes, "uint 320"),
                    (QueryBody, "raws [[1, 2], [3]]"),
                    (RespBody, "raws [[4, 5]]"),
                ]
            ),
            RawEventKind::Http => check_network!(
                body,
                HttpAttr,
                channel_vlan,
                vlan,
                [
                    (Method, "text POST"),
                    (Host, "text example.com"),
                    (Uri, "text /upload"),
                    (Referer, "text http://example.com/form"),
                    (Version, "text 1.1"),
                    (UserAgent, "text synthetic-agent"),
                    (RequestLen, "uint 331"),
                    (ResponseLen, "uint 332"),
                    (StatusCode, "uint 201"),
                    (StatusMsg, "text Created"),
                    (Username, "text http-user"),
                    (Password, "text http-password"),
                    (Cookie, "text session=1"),
                    (ContentEncoding, "text gzip"),
                    (ContentType, "text text/html"),
                    (CacheControl, "text no-cache"),
                    (Filenames, "texts a.bin|b.bin|c.bin"),
                    (MimeTypes, "texts application/a|application/b|application/c"),
                    (Body, &format!("raw {:?}", b"synthetic body")),
                    (State, "text done"),
                    (FileSha256, "texts http-hash-a||http-hash-c"),
                    (OmittedFiles, "uint 333"),
                ]
            ),
            RawEventKind::Rdp => check_network!(
                body,
                RdpAttr,
                channel_vlan,
                vlan,
                [(Cookie, "text mstshash=user")]
            ),
            RawEventKind::Smtp => check_network!(
                body,
                SmtpAttr,
                channel_vlan,
                vlan,
                [
                    (MailFrom, "text bounce@example.com"),
                    (Date, "text Fri, 02 Jan 2026 03:04:05 +0000"),
                    (From, "text from@example.com"),
                    (To, "text to@example.com"),
                    (Subject, "text synthetic subject"),
                    (Agent, "text synthetic-mailer"),
                    (State, "text sent"),
                    (MessageSha256, "text message-hash"),
                ]
            ),
            RawEventKind::Ntlm => check_network!(
                body,
                NtlmAttr,
                channel_vlan,
                vlan,
                [
                    (Protocol, "text smb"),
                    (Username, "text ntlm-user"),
                    (Hostname, "text ntlm-host"),
                    (Domainname, "text ntlm-domain"),
                    (Success, "text true"),
                ]
            ),
            RawEventKind::Kerberos => check_network!(
                body,
                KerberosAttr,
                channel_vlan,
                vlan,
                [
                    (ClientTime, "int 341"),
                    (ServerTime, "int 342"),
                    (ErrorCode, "uint 343"),
                    (ClientRealm, "text CLIENT.EXAMPLE"),
                    (CnameType, "uint 1"),
                    (ClientName, "texts client|admin"),
                    (Realm, "text EXAMPLE"),
                    (SnameType, "uint 2"),
                    (ServiceName, "texts krbtgt|EXAMPLE"),
                ]
            ),
            RawEventKind::Ssh => check_network!(
                body,
                SshAttr,
                channel_vlan,
                vlan,
                [
                    (Client, "text SSH-2.0-client"),
                    (Server, "text SSH-2.0-server"),
                    (CipherAlg, "text cipher"),
                    (MacAlg, "text mac"),
                    (CompressionAlg, "text compression"),
                    (KexAlg, "text kex"),
                    (HostKeyAlg, "text host-key"),
                    (HasshAlgorithms, "text hassh-algorithms"),
                    (Hassh, "text hassh"),
                    (HasshServerAlgorithms, "text hassh-server-algorithms"),
                    (HasshServer, "text hassh-server"),
                    (ClientShka, "text client-shka"),
                    (ServerShka, "text server-shka"),
                ]
            ),
            RawEventKind::DceRpc => check_network!(
                body,
                DceRpcAttr,
                channel_vlan,
                vlan,
                [
                    (ContextId, "uints 351"),
                    (AbstractSyntax, "texts 12345678-1234-5678-1234-56789abcdef0"),
                    (AbstractMajor, "uints 352"),
                    (AbstractMinor, "uints 353"),
                    (TransferSyntax, "texts 01020304-0506-0708-090a-0b0c0d0e0f10"),
                    (TransferMajor, "uints 354"),
                    (TransferMinor, "uints 355"),
                    (Acceptance, "uints 356"),
                    (Reason, "uints 357"),
                    (RequestContextId, "uints 1|2"),
                    (RequestOpnum, "uints 15|16"),
                    (OmittedContexts, "uint 358"),
                    (OmittedRequests, "uint 359"),
                    (Pipe, "text server\\pipe\\winreg"),
                    (SessionId, "uint 70368744177730"),
                    (Fid, "texts 1032547698badcfef1e2d3c4b5a69788"),
                    (ServerGuid, "texts 0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
                ]
            ),
            RawEventKind::Ftp => check_network!(
                body,
                FtpAttr,
                channel_vlan,
                vlan,
                [
                    (User, "text session-user"),
                    (Password, "text ftp-password"),
                    (Command, "texts STOR|QUIT"),
                    (ReplyCode, "texts 226|221"),
                    (ReplyMsg, "texts Transfer complete|Goodbye"),
                    (DataPassive, "bools true|false"),
                    (DataOrigAddr, "addrs 192.0.2.3|192.0.2.5"),
                    (DataRespAddr, "addrs 192.0.2.4|192.0.2.6"),
                    (DataRespPort, "uints 361|364"),
                    (File, "texts upload.bin|none"),
                    (FileSize, "uints 362|365"),
                    (FileId, "texts file-id-1|file-id-2"),
                    (CommandTime, "ints 1700000000000000363|0"),
                    (FileSha256, "texts ftp-hash|"),
                    (CommandUser, "texts command-user|"),
                    (Part, "uint 366"),
                ]
            ),
            RawEventKind::Mqtt => check_network!(
                body,
                MqttAttr,
                channel_vlan,
                vlan,
                [
                    (Protocol, "text MQTT"),
                    (Version, "uint 5"),
                    (ClientId, "text mqtt-client"),
                    (ConnackReason, "uint 3"),
                    (Subscribe, "texts topic/a|topic/b"),
                    (SubackReason, "uints 1|2"),
                    (OmittedSubscriptions, "uint 346"),
                ]
            ),
            RawEventKind::Ldap => check_network!(
                body,
                LdapAttr,
                channel_vlan,
                vlan,
                [
                    (MessageId, "uint 371"),
                    (Version, "uint 3"),
                    (Opcode, "texts bind|search"),
                    (Result, "texts success|referral"),
                    (DiagnosticMessage, "texts diagnostic-a|diagnostic-b"),
                    (Object, "texts object-a|object-b"),
                    (Argument, "texts argument-a|argument-b"),
                    (Times, "ints 1700000000000000372|-373"),
                    (OmittedOperations, "uint 374"),
                ]
            ),
            RawEventKind::Tls => check_network!(
                body,
                TlsAttr,
                channel_vlan,
                vlan,
                [
                    (ServerName, "text server.example"),
                    (AlpnProtocol, "text h2"),
                    (Ja3, "text ja3-hash"),
                    (Version, "text TLSv1.3"),
                    (ClientCipherSuites, "uints 4865|4866"),
                    (ClientExtensions, "uints 10|11"),
                    (Cipher, "uint 4867"),
                    (Extensions, "uints 43|51"),
                    (Ja3s, "text ja3s-hash"),
                    (Serial, "text serial"),
                    (SubjectCountry, "text KR"),
                    (SubjectOrgName, "text subject-org"),
                    (SubjectCommonName, "text subject-name"),
                    (ValidityNotBefore, "int 381"),
                    (ValidityNotAfter, "int 382"),
                    (SubjectAltName, "text alt.example"),
                    (IssuerCountry, "text US"),
                    (IssuerOrgName, "text issuer-org"),
                    (IssuerOrgUnitName, "text issuer-unit"),
                    (IssuerCommonName, "text issuer-name"),
                    (LastAlert, "uint 42"),
                    (Ja4, "text t13d1516h2_8daaf6152771_b186095e22b6"),
                ]
            ),
            RawEventKind::Smb => check_network!(
                body,
                SmbAttr,
                channel_vlan,
                vlan,
                [
                    (Command, "uint 5"),
                    (Path, "text \\\\server\\share"),
                    (Service, "text A:"),
                    (FileName, "text old.txt"),
                    (FileSize, "uint 391"),
                    (ResourceType, "uint 392"),
                    (Fid, "texts 0123456789abcdef0f1e2d3c4b5a6978"),
                    (CreateTime, "int 393"),
                    (AccessTime, "int 394"),
                    (WriteTime, "int 395"),
                    (ChangeTime, "int 396"),
                    (Dialect, "uint 785"),
                    (Status, "uint 3221225506"),
                    (SessionId, "uint 18446744073709551615"),
                    (TreeId, "uint 397"),
                    (User, "text smb-user"),
                    (Domain, "text smb-domain"),
                    (DesiredAccess, "uint 1179785"),
                    (CreateDisposition, "uint 398"),
                    (CreateAction, "uint 399"),
                    (ReadBytes, "uint 18446744073709551614"),
                    (WriteBytes, "uint 18446744073709551613"),
                    (NewFileName, "text new.txt"),
                    (Deleted, "bool true"),
                    (Encrypted, "bool false"),
                    (Continued, "bool true"),
                    (PreviousSessionId, "uint 18446744073709551612"),
                    (ServerGuid, "texts f0e1d2c3b4a5968778695a4b3c2d1e00"),
                    (MinWriteOffset, "uint 8589934593"),
                    (SetFileSize, "uint 4294967298"),
                    (RenameReplaces, "bool true"),
                    (CreateOptions, "uint 2147491843"),
                    (FileAttributes, "uint 2147483684"),
                    (ServerFlags, "uint 2147516421"),
                ]
            ),
            RawEventKind::Nfs => check_network!(
                body,
                NfsAttr,
                channel_vlan,
                vlan,
                [
                    (ReadFiles, "texts read-a|read-b"),
                    (WriteFiles, "texts write-a"),
                    (Part, "uint 401"),
                ]
            ),
            RawEventKind::Bootp => check_network!(
                body,
                BootpAttr,
                channel_vlan,
                vlan,
                [
                    (Op, "uint 1"),
                    (Htype, "uint 2"),
                    (Hops, "uint 3"),
                    (Xid, "uint 411"),
                    (CiAddr, "addr 192.0.2.11"),
                    (YiAddr, "addr 192.0.2.12"),
                    (SiAddr, "addr 192.0.2.13"),
                    (GiAddr, "addr 192.0.2.14"),
                    (ChAddr, "raw [0, 1, 2, 3, 4, 5]"),
                    (SName, "text boot-server"),
                    (File, "text boot-file"),
                ]
            ),
            RawEventKind::Dhcp => check_network!(
                body,
                DhcpAttr,
                channel_vlan,
                vlan,
                [
                    (MsgType, "uint 5"),
                    (CiAddr, "addr 192.0.2.21"),
                    (YiAddr, "addr 192.0.2.22"),
                    (SiAddr, "addr 192.0.2.23"),
                    (GiAddr, "addr 192.0.2.24"),
                    (SubNetMask, "addr 255.255.255.0"),
                    (Router, "addrs 192.0.2.25"),
                    (DomainNameServer, "addrs 192.0.2.26|192.0.2.27"),
                    (ReqIpAddr, "addr 192.0.2.28"),
                    (LeaseTime, "uint 421"),
                    (ServerId, "addr 192.0.2.29"),
                    (ParamReqList, "uints 1|3"),
                    (Message, "text dhcp-message"),
                    (RenewalTime, "uint 422"),
                    (RebindingTime, "uint 423"),
                    (ClassId, &format!("raw {:?}", b"class")),
                    (ClientIdType, "uint 7"),
                    (ClientId, "raw [6, 7, 8]"),
                    (OptionCode, "uints 61|77"),
                    (OptionData, "raws [[9, 10], [11]]"),
                ]
            ),
            RawEventKind::Radius => check_network!(
                body,
                RadiusAttr,
                channel_vlan,
                vlan,
                [
                    (Id, "uint 1"),
                    (Code, "uint 2"),
                    (RespCode, "uint 3"),
                    (Auth, "text auth"),
                    (RespAuth, "text resp-auth"),
                    (UserName, &format!("raw {:?}", b"radius-user")),
                    (UserPasswd, &format!("raw {:?}", b"radius-password")),
                    (ChapPasswd, &format!("raw {:?}", b"chap-password")),
                    (NasIp, "addr 192.0.2.31"),
                    (NasPort, "uint 431"),
                    (State, &format!("raw {:?}", b"state")),
                    (NasId, &format!("raw {:?}", b"nas-id")),
                    (NasPortType, "uint 432"),
                    (Message, "text radius-message"),
                ]
            ),
            RawEventKind::Icmp => check(
                body,
                &[
                    (IcmpAttr::SrcAddr, "addr 192.0.2.1"),
                    (IcmpAttr::DstAddr, "addr 2001:db8::2"),
                    (IcmpAttr::Proto, "uint 1"),
                    (IcmpAttr::StartTime, "int 1700000000000000001"),
                    (IcmpAttr::Duration, "int 1234567"),
                    (IcmpAttr::OrigPkts, "uint 11"),
                    (IcmpAttr::RespPkts, "uint 12"),
                    (IcmpAttr::OrigL2Bytes, "uint 1301"),
                    (IcmpAttr::RespL2Bytes, "uint 1402"),
                    (IcmpAttr::IcmpType, "uint 8"),
                    (IcmpAttr::IcmpCode, "uint 3"),
                    (IcmpAttr::Id, "uint 441"),
                    (IcmpAttr::SeqNum, "uint 442"),
                    (IcmpAttr::DataLen, "uint 443"),
                    (IcmpAttr::Payload, &format!("raw {:?}", b"ping")),
                    (IcmpAttr::InputPort, "text 0000:3b:00.0"),
                    (IcmpAttr::ChannelVlan, channel_vlan),
                    (IcmpAttr::Vlan, vlan),
                ],
            ),
            RawEventKind::Arp => check(
                body,
                &[
                    (ArpAttr::StartTime, "int 1700000000000000001"),
                    (ArpAttr::Op, "uint 2"),
                    (ArpAttr::SenderMac, "raw [0, 1, 2, 3, 4, 5]"),
                    (ArpAttr::SenderIp, "addr 192.0.2.1"),
                    (ArpAttr::TargetMac, "raw [6, 7, 8, 9, 10, 11]"),
                    (ArpAttr::TargetIp, "addr 2001:db8::2"),
                    (ArpAttr::EthSrcMac, "raw [12, 13, 14, 15, 16, 17]"),
                    (ArpAttr::EthDstMac, "raw [18, 19, 20, 21, 22, 23]"),
                    (ArpAttr::Gratuitous, "bool true"),
                    (ArpAttr::InputPort, "text 0000:3b:00.0"),
                    (ArpAttr::ChannelVlan, channel_vlan),
                    (ArpAttr::Vlan, vlan),
                ],
            ),
            other => panic!("{other:?} is not a network kind"),
        }
    }
}

/// A value a condition compares with.
#[derive(Clone, Copy, Debug)]
enum Operand<'a> {
    Text(&'a str),
    UInt(u64),
    SInt(i64),
    Bool(bool),
}

/// Returns whether a policy condition on the attribute named `name` matches
/// an event about `body`.
fn is_matched(body: &RawEventBody, name: &str, cmp_kind: AttrCmpKind, operand: Operand) -> bool {
    is_matched_by(body, name, cmp_kind, operand, None)
}

/// [`is_matched`] with a second value, that of a range.
fn is_matched_by(
    body: &RawEventBody,
    name: &str,
    cmp_kind: AttrCmpKind,
    operand: Operand,
    second: Option<u64>,
) -> bool {
    fn serialize<T: Serialize>(value: &T) -> Vec<u8> {
        bincode::DefaultOptions::new().serialize(value).unwrap()
    }
    let (value_kind, first_value) = match operand {
        Text(value) => (ValueKind::String, serialize(&value)),
        UInt(value) => (ValueKind::UInteger, serialize(&value)),
        SInt(value) => (ValueKind::Integer, serialize(&value)),
        Bool(value) => (ValueKind::Bool, serialize(&value)),
    };
    let policy = TriagePolicyInput {
        id: 1,
        name: "policy".to_string(),
        creation_time: time(),
        packet_attr: vec![PacketAttr {
            raw_event_kind: kind_of(body),
            attr_name: name.to_string(),
            value_kind,
            cmp_kind,
            first_value,
            second_value: second.map(|value| serialize(&value)),
            weight: Some(1.0),
        }],
        score: Vec::new(),
        response: vec![Response {
            minimum_score: 1.0,
            kind: ResponseKind::Manual,
        }],
    };
    let record = stored(raw_event_event(time(), SENSOR, body.clone()));
    !record.score_against_policies(&[policy]).is_empty()
}

#[test]
fn origin_attributes_match_their_own_value_under_every_network_kind() {
    for (mut body, offset) in network_bodies().into_iter().zip(0..) {
        let kind = kind_of(&body);
        let channel_vlan = u64::from(FIRST_CHANNEL_VLAN + offset);
        let vlan = u64::from(FIRST_VLAN + offset);
        for (name, own, other) in [
            (CHANNEL_VLAN_ATTR, channel_vlan, vlan),
            (VLAN_ATTR, vlan, channel_vlan),
        ] {
            assert!(is_matched(&body, name, Equal, UInt(own)), "{kind:?} {name}");
            assert!(
                !is_matched(&body, name, NotEqual, UInt(own)),
                "{kind:?} {name}"
            );
            assert!(
                !is_matched(&body, name, Equal, UInt(other)),
                "{kind:?} {name}"
            );
            assert!(
                is_matched(&body, name, NotEqual, UInt(other)),
                "{kind:?} {name}"
            );
        }
        assert!(is_matched(
            &body,
            INPUT_PORT_ATTR,
            Contain,
            Text(INPUT_PORT)
        ));
        assert!(!is_matched(
            &body,
            INPUT_PORT_ATTR,
            NotContain,
            Text(INPUT_PORT)
        ));
        assert!(!is_matched(&body, INPUT_PORT_ATTR, Equal, Text(INPUT_PORT)));

        // Without a tag, a VLAN attribute has no value, and matches neither
        // VLAN 0 nor "not VLAN 10". An empty input port is a value.
        *origin_mut(&mut body) = raw_event::CaptureOrigin::default();
        for name in [CHANNEL_VLAN_ATTR, VLAN_ATTR] {
            assert!(read(&body, name).is_none(), "{kind:?} {name}");
            for (cmp_kind, value) in [(Equal, 0), (NotEqual, 0), (NotEqual, 10)] {
                assert!(
                    !is_matched(&body, name, cmp_kind, UInt(value)),
                    "{kind:?} {name} {value}"
                );
            }
        }
        assert!(is_matched(
            &body,
            INPUT_PORT_ATTR,
            NotContain,
            Text(INPUT_PORT)
        ));

        // VLAN 0 is a value of its own.
        origin_mut(&mut body).vlan = Some(0);
        origin_mut(&mut body).channel_vlan = Some(0);
        for name in [CHANNEL_VLAN_ATTR, VLAN_ATTR] {
            assert!(is_matched(&body, name, Equal, UInt(0)), "{kind:?} {name}");
        }
    }
}

#[test]
fn arp_vlan_conditions_read_only_the_vlan_of_the_original_network() {
    let mut body = network_bodies().pop().unwrap();
    assert_eq!(kind_of(&body), RawEventKind::Arp);
    for (channel_vlan, vlan) in [
        (None, Some(42)),
        (Some(42), None),
        (Some(42), Some(43)),
        (Some(43), Some(42)),
        (None, None),
    ] {
        let origin = origin_mut(&mut body);
        origin.channel_vlan = channel_vlan;
        origin.vlan = vlan;
        for (name, value) in [(VLAN_ATTR, vlan), (CHANNEL_VLAN_ATTR, channel_vlan)] {
            let context = format!("{name} of {channel_vlan:?} and {vlan:?}");
            assert_eq!(
                is_matched(&body, name, Equal, UInt(42)),
                value == Some(42),
                "{context}"
            );
            assert_eq!(
                is_matched(&body, name, NotEqual, UInt(42)),
                value.is_some_and(|value| value != 42),
                "{context}"
            );
        }
    }
}

/// Returns the filled SMB body.
fn smb() -> raw_event::Smb {
    let RawEventBody::Smb(smb) = body_of(RawEventKind::Smb) else {
        unreachable!()
    };
    smb
}

#[test]
fn new_protocol_attributes_compare_as_the_type_of_their_field() {
    for (kind, name, matched, missed) in [
        (
            RawEventKind::Conn,
            ConnAttr::Continued.to_string(),
            (Equal, Bool(true)),
            (NotEqual, Bool(true)),
        ),
        (
            RawEventKind::Conn,
            ConnAttr::OrigMissedBytes.to_string(),
            (Greater, UInt(20)),
            (Greater, UInt(21)),
        ),
        (
            RawEventKind::Conn,
            ConnAttr::RespMissedBytes.to_string(),
            (Equal, UInt(22)),
            (Equal, UInt(21)),
        ),
        (
            RawEventKind::Tls,
            TlsAttr::Ja4.to_string(),
            (Contain, Text("t13d1516h2")),
            (NotContain, Text("t13d1516h2")),
        ),
        (
            RawEventKind::Http,
            HttpAttr::FileSha256.to_string(),
            (Contain, Text("http-hash-c")),
            (NotContain, Text("http-hash-c")),
        ),
        (
            RawEventKind::Ftp,
            FtpAttr::CommandTime.to_string(),
            (Equal, SInt(1_700_000_000_000_000_363)),
            (NotEqual, SInt(0)),
        ),
        (
            RawEventKind::Ftp,
            FtpAttr::FileSha256.to_string(),
            (Contain, Text("ftp-hash")),
            (NotContain, Text("ftp-hash")),
        ),
        (
            RawEventKind::Ftp,
            FtpAttr::CommandUser.to_string(),
            (Contain, Text("command-user")),
            (Contain, Text("session-user")),
        ),
        (
            RawEventKind::Smtp,
            SmtpAttr::MessageSha256.to_string(),
            (Contain, Text("message-hash")),
            (NotContain, Text("message-hash")),
        ),
        (
            RawEventKind::Ldap,
            LdapAttr::Times.to_string(),
            (Equal, SInt(-373)),
            (NotEqual, SInt(-373)),
        ),
    ] {
        let body = body_of(kind);
        assert!(is_matched(&body, &name, matched.0, matched.1), "{name}");
        assert!(!is_matched(&body, &name, missed.0, missed.1), "{name}");
    }

    let body = RawEventBody::Smb(smb());
    for (attr, value) in [
        (SmbAttr::Dialect, UInt(0x0311)),
        (SmbAttr::Status, UInt(0xc000_0022)),
        (SmbAttr::SessionId, UInt(u64::MAX)),
        (SmbAttr::TreeId, UInt(397)),
        (SmbAttr::DesiredAccess, UInt(0x0012_0089)),
        (SmbAttr::CreateDisposition, UInt(398)),
        (SmbAttr::CreateAction, UInt(399)),
        (SmbAttr::ReadBytes, UInt(u64::MAX - 1)),
        (SmbAttr::WriteBytes, UInt(u64::MAX - 2)),
        (SmbAttr::PreviousSessionId, UInt(u64::MAX - 3)),
        (SmbAttr::Deleted, Bool(true)),
        (SmbAttr::Encrypted, Bool(false)),
        (SmbAttr::Continued, Bool(true)),
        (SmbAttr::User, Text("smb-user")),
        (SmbAttr::Domain, Text("smb-domain")),
        (SmbAttr::NewFileName, Text("new.txt")),
        (
            SmbAttr::ServerGuid,
            Text("f0e1d2c3b4a5968778695a4b3c2d1e00"),
        ),
    ] {
        let name = attr.to_string();
        let (positive, negative) = match value {
            Text(_) => (Contain, NotContain),
            _ => (Equal, NotEqual),
        };
        assert!(is_matched(&body, &name, positive, value), "{name}");
        assert!(!is_matched(&body, &name, negative, value), "{name}");
        if matches!(value, Text(_)) {
            // Text has no other comparison.
            assert!(!is_matched(&body, &name, Equal, value), "{name}");
        }
    }
}

/// Checks that each attribute reads the described value, whether it stands
/// for "unknown" or not.
fn check_reads<A: Display>(body: &RawEventBody, expected: &[(A, &str)]) {
    for (attr, want) in expected {
        let value = read(body, &attr.to_string()).unwrap_or_else(|| panic!("{attr}"));
        assert_eq!(describe(&value), *want, "{attr}");
    }
}

#[test]
fn unknown_values_are_read_as_stored() {
    let RawEventBody::Conn(mut conn) = body_of(RawEventKind::Conn) else {
        unreachable!()
    };
    conn.continued = false;
    conn.orig_missed_bytes = 0;
    conn.resp_missed_bytes = 0;
    check_reads(
        &RawEventBody::Conn(conn),
        &[
            (ConnAttr::Continued, "bool false"),
            (ConnAttr::OrigMissedBytes, "uint 0"),
            (ConnAttr::RespMissedBytes, "uint 0"),
        ],
    );
    let RawEventBody::Tls(mut tls) = body_of(RawEventKind::Tls) else {
        unreachable!()
    };
    tls.ja4.clear();
    check_reads(&RawEventBody::Tls(tls), &[(TlsAttr::Ja4, "text ")]);
    let RawEventBody::Smtp(mut smtp) = body_of(RawEventKind::Smtp) else {
        unreachable!()
    };
    smtp.message_sha256.clear();
    check_reads(
        &RawEventBody::Smtp(smtp),
        &[(SmtpAttr::MessageSha256, "text ")],
    );

    let body = RawEventBody::Smb(raw_event::Smb {
        command: u16::MAX,
        fid: [0; 16],
        dialect: 0,
        status: u32::MAX,
        session_id: 0,
        tree_id: 0,
        user: String::new(),
        domain: String::new(),
        desired_access: 0,
        create_disposition: 0,
        create_action: u32::MAX,
        read_bytes: 0,
        write_bytes: 0,
        new_file_name: String::new(),
        deleted: false,
        encrypted: false,
        continued: false,
        previous_session_id: 0,
        server_guid: [0; 16],
        ..smb()
    });
    check_reads(
        &body,
        &[
            (SmbAttr::Command, "uint 65535"),
            (SmbAttr::Fid, "texts 00000000000000000000000000000000"),
            (SmbAttr::Dialect, "uint 0"),
            (SmbAttr::Status, "uint 4294967295"),
            (SmbAttr::SessionId, "uint 0"),
            (SmbAttr::TreeId, "uint 0"),
            (SmbAttr::User, "text "),
            (SmbAttr::Domain, "text "),
            (SmbAttr::DesiredAccess, "uint 0"),
            (SmbAttr::CreateDisposition, "uint 0"),
            (SmbAttr::CreateAction, "uint 4294967295"),
            (SmbAttr::ReadBytes, "uint 0"),
            (SmbAttr::WriteBytes, "uint 0"),
            (SmbAttr::NewFileName, "text "),
            (SmbAttr::Deleted, "bool false"),
            (SmbAttr::Encrypted, "bool false"),
            (SmbAttr::Continued, "bool false"),
            (SmbAttr::PreviousSessionId, "uint 0"),
            (
                SmbAttr::ServerGuid,
                "texts 00000000000000000000000000000000",
            ),
        ],
    );
    for (attr, value) in [
        (SmbAttr::Command, u64::from(u16::MAX)),
        (SmbAttr::Status, u64::from(u32::MAX)),
    ] {
        assert!(is_matched(&body, &attr.to_string(), Equal, UInt(value)));
    }
}

/// Each number is read from its own field, up to the maximum of its type and
/// with its unknown value like any other.
#[test]
fn number_fields_read_their_own_field() {
    for field in &NUMBER_FIELDS {
        let name = field.attr;
        for value in [field.filled, field.unknown, field.max] {
            let mut body = body_of(field.kind);
            (field.set)(&mut body, value);
            for other in NUMBER_FIELDS
                .iter()
                .filter(|other| other.kind == field.kind)
            {
                let want = if other.attr == name {
                    value
                } else {
                    other.filled
                };
                assert_eq!(
                    describe(&read(&body, other.attr).unwrap()),
                    format!("uint {want}"),
                    "{:?} {} with {name} {value}",
                    field.kind,
                    other.attr
                );
            }
        }
    }
}

#[test]
fn number_fields_match_equal_not_equal_and_range_conditions() {
    for field in &NUMBER_FIELDS {
        for value in [field.filled, field.unknown, field.max] {
            let mut body = body_of(field.kind);
            (field.set)(&mut body, value);
            let context = format!("{:?} {} {value}", field.kind, field.attr);
            let is = |cmp_kind, first| is_matched(&body, field.attr, cmp_kind, UInt(first));
            let is_in = |cmp_kind, first, second| {
                is_matched_by(&body, field.attr, cmp_kind, UInt(first), Some(second))
            };

            assert!(is(Equal, value), "{context}");
            assert!(!is(NotEqual, value), "{context}");
            assert!(is(GreaterOrEqual, value), "{context}");
            assert!(is(LessOrEqual, value), "{context}");
            assert!(!is(Greater, value), "{context}");
            assert!(!is(Less, value), "{context}");
            assert!(is_in(CloseRange, value, value), "{context}");
            assert!(!is_in(NotCloseRange, value, value), "{context}");
            if let Some(below) = value.checked_sub(1) {
                assert!(!is(Equal, below), "{context}");
                assert!(is(NotEqual, below), "{context}");
                assert!(is(Greater, below), "{context}");
                assert!(is_in(LeftOpenRange, below, value), "{context}");
                assert!(!is_in(RightOpenRange, below, value), "{context}");
                assert!(!is_in(OpenRange, below, value), "{context}");
            }
            if let Some(above) = value.checked_add(1) {
                assert!(!is(Equal, above), "{context}");
                assert!(is(NotEqual, above), "{context}");
                assert!(is(Less, above), "{context}");
                assert!(is_in(RightOpenRange, value, above), "{context}");
                assert!(!is_in(LeftOpenRange, value, above), "{context}");
                if let Some(below) = value.checked_sub(1) {
                    assert!(is_in(OpenRange, below, above), "{context}");
                    assert!(!is_in(NotOpenRange, below, above), "{context}");
                }
            }
        }
    }
}

#[test]
fn rename_replaces_compares_as_a_boolean() {
    for value in [true, false] {
        let body = RawEventBody::Smb(raw_event::Smb {
            rename_replaces: value,
            ..smb()
        });
        let is = |cmp_kind, value| is_matched(&body, "Replace on Rename", cmp_kind, value);
        assert!(is(Equal, Bool(value)));
        assert!(!is(Equal, Bool(!value)));
        assert!(is(NotEqual, Bool(!value)));
        assert!(!is(NotEqual, Bool(value)));
    }
}

#[test]
fn unknown_smb_and_dce_rpc_fields_are_read_as_stored() {
    const ZEROS: &str = "00000000000000000000000000000000";
    let [smb, over_tcp] = unknown_smb_and_dce_rpc();
    check_reads(
        &smb,
        &[
            (SmbAttr::MinWriteOffset, "uint 18446744073709551615"),
            (SmbAttr::SetFileSize, "uint 18446744073709551615"),
            (SmbAttr::RenameReplaces, "bool false"),
            (SmbAttr::CreateOptions, "uint 0"),
            (SmbAttr::FileAttributes, "uint 0"),
            (SmbAttr::ServerFlags, "uint 0"),
        ],
    );
    let zeros = format!("texts {ZEROS}");
    check_reads(
        &over_tcp,
        &[
            (DceRpcAttr::Pipe, "text "),
            (DceRpcAttr::SessionId, "uint 0"),
            (DceRpcAttr::Fid, &zeros),
            (DceRpcAttr::ServerGuid, &zeros),
        ],
    );
    // A condition sees the value too: a negated one matches it.
    for (body, name, cmp_kind, value) in [
        (&smb, "Lowest Write Offset", Greater, UInt(0)),
        (&smb, "Replace on Rename", Equal, Bool(false)),
        (&smb, "Replace on Rename", NotEqual, Bool(true)),
        (&over_tcp, "Pipe Name", NotContain, Text("winreg")),
        (&over_tcp, "File ID", Contain, Text(ZEROS)),
        (&over_tcp, "Server GUID", Contain, Text(ZEROS)),
    ] {
        assert!(is_matched(body, name, cmp_kind, value), "{name}");
    }
}

/// `Session ID`, `File ID` and `Server GUID` name an attribute of both kinds,
/// which reads the body of its own kind.
#[test]
fn smb_and_dce_rpc_share_names_but_not_values() {
    let smb = RawEventBody::Smb(smb());
    let rpc = body_of(RawEventKind::DceRpc);
    for (name, of_smb, of_rpc) in [
        ("Session ID", UInt(u64::MAX), UInt(0x4000_0000_0042)),
        (
            "File ID",
            Text("0123456789abcdef0f1e2d3c4b5a6978"),
            Text("1032547698badcfef1e2d3c4b5a69788"),
        ),
        (
            "Server GUID",
            Text("f0e1d2c3b4a5968778695a4b3c2d1e00"),
            Text("0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
        ),
    ] {
        for (body, own, other) in [(&smb, of_smb, of_rpc), (&rpc, of_rpc, of_smb)] {
            let (positive, negative) = match own {
                Text(_) => (Contain, NotContain),
                _ => (Equal, NotEqual),
            };
            assert!(is_matched(body, name, positive, own), "{name}");
            assert!(!is_matched(body, name, negative, own), "{name}");
            assert!(!is_matched(body, name, positive, other), "{name}");
            assert!(is_matched(body, name, negative, other), "{name}");
            if matches!(own, Text(_)) {
                // It is not a number, nor text in other digits.
                assert!(!is_matched(body, name, NotEqual, UInt(0)), "{name}");
                assert!(!is_matched(body, name, Contain, Text("ABCDEF")), "{name}");
            }
        }
    }
}

/// A pipe whose open was not seen has a file ID but no name.
#[test]
fn a_pipe_without_a_name_keeps_its_file_id() {
    let RawEventBody::DceRpc(mut rpc) = body_of(RawEventKind::DceRpc) else {
        unreachable!()
    };
    let named = RawEventBody::DceRpc(rpc.clone());
    rpc.pipe.clear();
    let unnamed = RawEventBody::DceRpc(rpc);
    let fid = Text("1032547698badcfef1e2d3c4b5a69788");
    for (body, is_named) in [(&named, true), (&unnamed, false)] {
        assert!(is_matched(body, "File ID", Contain, fid));
        assert_eq!(
            is_matched(body, "Pipe Name", Contain, Text("winreg")),
            is_named
        );
        assert_eq!(
            is_matched(body, "Pipe Name", NotContain, Text("winreg")),
            !is_named
        );
    }
}

#[test]
fn smb_file_ids_compare_as_hexadecimal_text() {
    let name = SmbAttr::Fid.to_string();
    let smb2 = RawEventBody::Smb(smb());
    // An SMB1 file ID, 0x4001, takes the first two bytes, little-endian.
    let mut fid = [0; 16];
    fid[..2].copy_from_slice(&0x4001_u16.to_le_bytes());
    let smb1 = RawEventBody::Smb(raw_event::Smb {
        dialect: 1,
        fid,
        ..smb()
    });
    for (body, text) in [
        (&smb2, "0123456789abcdef0f1e2d3c4b5a6978"),
        (&smb1, "01400000000000000000000000000000"),
    ] {
        assert!(is_matched(body, &name, Contain, Text(text)));
        assert!(!is_matched(body, &name, NotContain, Text(text)));
        assert!(!is_matched(body, &name, Contain, Text("ABCDEF")));
        assert!(!is_matched(body, &name, Equal, Text(text)));
    }
    assert!(is_matched(
        &smb1,
        &name,
        NotContain,
        Text("0123456789abcdef")
    ));
    // A stored policy that tests the file ID as a number no longer matches.
    for cmp_kind in [Equal, NotEqual, Greater] {
        for value in [0, 0x4001] {
            assert!(!is_matched(&smb1, &name, cmp_kind, UInt(value)));
        }
    }
}

#[test]
fn new_lists_keep_unknown_elements_and_differ_when_empty() {
    // The unknown elements stay in place and are compared as they are.
    let ftp = body_of(RawEventKind::Ftp);
    assert!(is_matched(
        &ftp,
        &FtpAttr::CommandTime.to_string(),
        Equal,
        SInt(0)
    ));

    // The lists of an FTP body without commands have no value.
    let RawEventBody::Ftp(mut ftp) = ftp else {
        unreachable!()
    };
    ftp.commands.clear();
    let ftp = RawEventBody::Ftp(ftp);
    for (attr, cmp_kind, value) in [
        (FtpAttr::CommandTime, NotEqual, SInt(1)),
        (FtpAttr::FileSha256, NotContain, Text("hash")),
        (FtpAttr::CommandUser, NotContain, Text("user")),
    ] {
        let name = attr.to_string();
        assert!(read(&ftp, &name).is_none(), "{name}");
        assert!(!is_matched(&ftp, &name, cmp_kind, value), "{name}");
    }

    // An empty HTTP or LDAP list is a value, which negated conditions match.
    let RawEventBody::Http(mut http) = body_of(RawEventKind::Http) else {
        unreachable!()
    };
    http.file_sha256.clear();
    let http = RawEventBody::Http(http);
    let name = HttpAttr::FileSha256.to_string();
    check_reads(&http, &[(HttpAttr::FileSha256, "texts ")]);
    assert!(is_matched(&http, &name, NotContain, Text("hash")));
    assert!(!is_matched(&http, &name, Contain, Text("")));

    let RawEventBody::Ldap(mut ldap) = body_of(RawEventKind::Ldap) else {
        unreachable!()
    };
    ldap.times.clear();
    let ldap = RawEventBody::Ldap(ldap);
    let name = LdapAttr::Times.to_string();
    check_reads(&ldap, &[(LdapAttr::Times, "ints ")]);
    assert!(is_matched(&ldap, &name, NotEqual, SInt(0)));
    assert!(!is_matched(&ldap, &name, Equal, SInt(0)));
}
