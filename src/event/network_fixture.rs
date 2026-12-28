//! Network raw event bodies with every field filled, shared by the event
//! tests.
//!
//! The fields of one body have distinct values, so that a test tells apart
//! which field was read or written. The bodies are part of the stored-format
//! baseline (see `format_baseline`): changing a value here changes the bytes
//! compared there.

use review_protocol::types::{
    RawEventBody, RawEventKind,
    raw_event::{
        self, CaptureOrigin, DceRpcContext, DnsEdns, DnsEdnsOption, DnsRecordData,
        DnsResourceRecord, FtpCommand,
    },
};

use super::fixture::{ip, kind_of};

/// The input port of [`origin`].
pub(super) const INPUT_PORT: &str = "0000:3b:00.0";

/// The channel VLAN of the first body of [`network_bodies`]; each next body
/// has the next one.
pub(super) const FIRST_CHANNEL_VLAN: u16 = 1001;

/// The VLAN of the first body of [`network_bodies`]; each next body has the
/// next one.
pub(super) const FIRST_VLAN: u16 = 2001;

/// The file ID of the SMB bodies.
const SMB2_FID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];

/// The server GUID of the SMB bodies.
const SERVER_GUID: [u8; 16] = [
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x00,
];

/// The file ID of the pipe of the [`dce_rpc`] body.
const PIPE_FID: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88,
];

/// The server GUID of the [`dce_rpc`] body.
const PIPE_SERVER_GUID: [u8; 16] = [
    0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9,
];

/// Returns an origin with every part filled.
pub(super) fn origin() -> CaptureOrigin {
    CaptureOrigin {
        input_port: INPUT_PORT.to_string(),
        channel_vlan: Some(FIRST_CHANNEL_VLAN),
        vlan: Some(FIRST_VLAN),
    }
}

fn texts(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Expands to a body of kind `$kind` with the connection fields and the
/// origin the network bodies share, and the given fields of its own.
macro_rules! network_body {
    ($kind:ident { $($field:ident: $value:expr),* $(,)? }) => {
        RawEventBody::$kind(raw_event::$kind {
            orig_addr: ip("192.0.2.1"),
            orig_port: 50001,
            resp_addr: ip("2001:db8::2"),
            resp_port: 10002,
            proto: 6,
            start_time: 1_700_000_000_000_000_001,
            duration: 1_234_567,
            orig_pkts: 11,
            resp_pkts: 12,
            orig_l2_bytes: 1301,
            resp_l2_bytes: 1402,
            $($field: $value,)*
            origin: origin(),
        })
    };
}

fn conn() -> RawEventBody {
    network_body!(Conn {
        conn_state: "SF".to_string(),
        service: "http".to_string(),
        orig_bytes: 77,
        resp_bytes: 295,
        continued: true,
        orig_missed_bytes: 21,
        resp_missed_bytes: 22,
    })
}

fn record(name: &str, rtype: u16, class: u16, ttl: u32, data: DnsRecordData) -> DnsResourceRecord {
    DnsResourceRecord {
        name: name.to_string(),
        rtype,
        class,
        ttl,
        data,
    }
}

fn dns_answers() -> Vec<DnsResourceRecord> {
    vec![
        record(
            "example.com",
            1,
            2,
            60,
            DnsRecordData::Address(ip("192.0.2.80")),
        ),
        record(
            "www.example.com",
            5,
            3,
            120,
            DnsRecordData::Name("alias.example.com".to_string()),
        ),
        record(
            "text.example.com",
            16,
            4,
            180,
            DnsRecordData::Txt(vec![b"one".to_vec(), b"two".to_vec()]),
        ),
    ]
}

fn dns_authorities() -> Vec<DnsResourceRecord> {
    vec![
        record(
            "soa.example.com",
            6,
            7,
            240,
            DnsRecordData::Soa {
                mname: "ns.example.com".to_string(),
                rname: "admin.example.com".to_string(),
                serial: 401,
                refresh: 402,
                retry: 403,
                expire: 404,
                minimum: 405,
            },
        ),
        record(
            "mx.example.com",
            15,
            8,
            300,
            DnsRecordData::Mx {
                preference: 406,
                exchange: "mail.example.com".to_string(),
            },
        ),
    ]
}

fn dns_additionals() -> Vec<DnsResourceRecord> {
    vec![
        record(
            "srv.example.com",
            33,
            9,
            360,
            DnsRecordData::Srv {
                priority: 407,
                weight: 408,
                port: 409,
                target: "host.example.com".to_string(),
            },
        ),
        record(
            "raw.example.com",
            99,
            10,
            420,
            DnsRecordData::Raw(vec![1, 2, 3]),
        ),
        record(
            "log.example.com",
            98,
            11,
            480,
            DnsRecordData::Text("imported".to_string()),
        ),
    ]
}

/// Returns a DNS body whose flags are `flags`, in the order of its fields.
fn dns_with_flags(flags: [bool; 6]) -> RawEventBody {
    let [aa, tc, rd, ra, ad, cd] = flags;
    network_body!(Dns {
        query: "example.com".to_string(),
        trans_id: 301,
        rtt: 302,
        qclass: 303,
        qtype: 304,
        rcode: 305,
        aa_flag: aa,
        tc_flag: tc,
        rd_flag: rd,
        ra_flag: ra,
        ad_flag: ad,
        cd_flag: cd,
        answers: dns_answers(),
        authorities: dns_authorities(),
        additionals: dns_additionals(),
        edns: Some(DnsEdns {
            udp_payload_size: 1232,
            extended_rcode: 2,
            version: 1,
            dnssec_ok: true,
            options: vec![DnsEdnsOption {
                code: 10,
                data: vec![4, 5, 6],
            }],
        }),
    })
}

fn malformed_dns() -> RawEventBody {
    network_body!(MalformedDns {
        trans_id: 311,
        flags: 312,
        question_count: 313,
        answer_count: 314,
        authority_count: 315,
        additional_count: 316,
        query_count: 317,
        resp_count: 318,
        query_bytes: 319,
        resp_bytes: 320,
        query_body: vec![vec![1, 2], vec![3]],
        resp_body: vec![vec![4, 5]],
    })
}

fn http() -> RawEventBody {
    network_body!(Http {
        method: "POST".to_string(),
        host: "example.com".to_string(),
        uri: "/upload".to_string(),
        referer: "http://example.com/form".to_string(),
        version: "1.1".to_string(),
        user_agent: "synthetic-agent".to_string(),
        request_len: 331,
        response_len: 332,
        status_code: 201,
        status_msg: "Created".to_string(),
        username: "http-user".to_string(),
        password: "http-password".to_string(),
        cookie: "session=1".to_string(),
        content_encoding: "gzip".to_string(),
        content_type: "text/html".to_string(),
        cache_control: "no-cache".to_string(),
        filenames: texts(&["a.bin", "b.bin", "c.bin"]),
        mime_types: texts(&["application/a", "application/b", "application/c"]),
        body: b"synthetic body".to_vec(),
        state: "done".to_string(),
        request_header_names: texts(&["Host", "User-Agent"]),
        accept: "*/*".to_string(),
        connection: "keep-alive".to_string(),
        accept_encoding: "br".to_string(),
        accept_language: "en".to_string(),
        pragma: "x-pragma".to_string(),
        // The hash of the second file is unknown.
        file_sha256: texts(&["http-hash-a", "", "http-hash-c"]),
        omitted_files: 333,
    })
}

fn rdp() -> RawEventBody {
    network_body!(Rdp {
        cookie: "mstshash=user".to_string(),
    })
}

fn smtp() -> RawEventBody {
    network_body!(Smtp {
        mailfrom: "bounce@example.com".to_string(),
        date: "Fri, 02 Jan 2026 03:04:05 +0000".to_string(),
        from: "from@example.com".to_string(),
        to: "to@example.com".to_string(),
        subject: "synthetic subject".to_string(),
        agent: "synthetic-mailer".to_string(),
        state: "sent".to_string(),
        message_sha256: "message-hash".to_string(),
    })
}

fn ntlm() -> RawEventBody {
    network_body!(Ntlm {
        protocol: "smb".to_string(),
        username: "ntlm-user".to_string(),
        hostname: "ntlm-host".to_string(),
        domainname: "ntlm-domain".to_string(),
        success: "true".to_string(),
    })
}

fn kerberos() -> RawEventBody {
    network_body!(Kerberos {
        client_time: 341,
        server_time: 342,
        error_code: 343,
        client_realm: "CLIENT.EXAMPLE".to_string(),
        cname_type: 1,
        cname: texts(&["client", "admin"]),
        realm: "EXAMPLE".to_string(),
        sname_type: 2,
        sname: texts(&["krbtgt", "EXAMPLE"]),
    })
}

fn ssh() -> RawEventBody {
    network_body!(Ssh {
        client: "SSH-2.0-client".to_string(),
        server: "SSH-2.0-server".to_string(),
        cipher_alg: "cipher".to_string(),
        mac_alg: "mac".to_string(),
        compression_alg: "compression".to_string(),
        kex_alg: "kex".to_string(),
        host_key_alg: "host-key".to_string(),
        hassh_algorithms: "hassh-algorithms".to_string(),
        hassh: "hassh".to_string(),
        hassh_server_algorithms: "hassh-server-algorithms".to_string(),
        hassh_server: "hassh-server".to_string(),
        client_shka: "client-shka".to_string(),
        server_shka: "server-shka".to_string(),
    })
}

fn dce_rpc() -> RawEventBody {
    network_body!(DceRpc {
        context: vec![DceRpcContext {
            id: 351,
            abstract_syntax: 0x7856_3412_3412_7856_1234_5678_9abc_def0,
            abstract_major: 352,
            abstract_minor: 353,
            transfer_syntax: 0x0403_0201_0605_0807_090a_0b0c_0d0e_0f10,
            transfer_major: 354,
            transfer_minor: 355,
            acceptance: 356,
            reason: 357,
        }],
        request: texts(&["1:15", "2:16"]),
        omitted_contexts: 358,
        omitted_requests: 359,
        pipe: "server\\pipe\\winreg".to_string(),
        session_id: 0x4000_0000_0042,
        fid: PIPE_FID,
        server_guid: PIPE_SERVER_GUID,
    })
}

fn ftp() -> RawEventBody {
    network_body!(Ftp {
        user: "session-user".to_string(),
        password: "ftp-password".to_string(),
        commands: vec![
            FtpCommand {
                command: "STOR".to_string(),
                reply_code: "226".to_string(),
                reply_msg: "Transfer complete".to_string(),
                data_passive: true,
                data_orig_addr: ip("192.0.2.3"),
                data_resp_addr: ip("192.0.2.4"),
                data_resp_port: 361,
                file: "upload.bin".to_string(),
                file_size: 362,
                file_id: "file-id-1".to_string(),
                time: 1_700_000_000_000_000_363,
                file_sha256: "ftp-hash".to_string(),
                user: "command-user".to_string(),
            },
            // A command whose time, hash and user are unknown.
            FtpCommand {
                command: "QUIT".to_string(),
                reply_code: "221".to_string(),
                reply_msg: "Goodbye".to_string(),
                data_passive: false,
                data_orig_addr: ip("192.0.2.5"),
                data_resp_addr: ip("192.0.2.6"),
                data_resp_port: 364,
                file: "none".to_string(),
                file_size: 365,
                file_id: "file-id-2".to_string(),
                time: 0,
                file_sha256: String::new(),
                user: String::new(),
            },
        ],
        part: 366,
    })
}

fn mqtt() -> RawEventBody {
    network_body!(Mqtt {
        protocol: "MQTT".to_string(),
        version: 5,
        client_id: "mqtt-client".to_string(),
        connack_reason: 3,
        subscribe: texts(&["topic/a", "topic/b"]),
        suback_reason: vec![1, 2],
        omitted_subscriptions: 346,
    })
}

fn ldap() -> RawEventBody {
    network_body!(Ldap {
        message_id: 371,
        version: 3,
        opcode: texts(&["bind", "search"]),
        result: texts(&["success", "referral"]),
        diagnostic_message: texts(&["diagnostic-a", "diagnostic-b"]),
        object: texts(&["object-a", "object-b"]),
        argument: texts(&["argument-a", "argument-b"]),
        times: vec![1_700_000_000_000_000_372, -373],
        omitted_operations: 374,
    })
}

fn tls() -> RawEventBody {
    network_body!(Tls {
        server_name: "server.example".to_string(),
        alpn_protocol: "h2".to_string(),
        ja3: "ja3-hash".to_string(),
        version: "TLSv1.3".to_string(),
        client_cipher_suites: vec![4865, 4866],
        client_extensions: vec![10, 11],
        cipher: 4867,
        extensions: vec![43, 51],
        ja3s: "ja3s-hash".to_string(),
        serial: "serial".to_string(),
        subject_country: "KR".to_string(),
        subject_org_name: "subject-org".to_string(),
        subject_common_name: "subject-name".to_string(),
        validity_not_before: 381,
        validity_not_after: 382,
        subject_alt_name: "alt.example".to_string(),
        issuer_country: "US".to_string(),
        issuer_org_name: "issuer-org".to_string(),
        issuer_org_unit_name: "issuer-unit".to_string(),
        issuer_common_name: "issuer-name".to_string(),
        last_alert: 42,
        ja4: "t13d1516h2_8daaf6152771_b186095e22b6".to_string(),
    })
}

/// Returns an SMB2 body whose `deleted`, `encrypted`, `continued` and
/// `rename_replaces` are `flags`, with the largest 64-bit values.
fn smb_with_flags(flags: [bool; 4]) -> RawEventBody {
    let [deleted, encrypted, continued, rename_replaces] = flags;
    network_body!(Smb {
        command: 5,
        path: "\\\\server\\share".to_string(),
        service: "A:".to_string(),
        file_name: "old.txt".to_string(),
        file_size: 391,
        resource_type: 392,
        fid: SMB2_FID,
        create_time: 393,
        access_time: 394,
        write_time: 395,
        change_time: 396,
        dialect: 0x0311,
        status: 0xc000_0022,
        session_id: u64::MAX,
        tree_id: 397,
        user: "smb-user".to_string(),
        domain: "smb-domain".to_string(),
        desired_access: 0x0012_0089,
        create_disposition: 398,
        create_action: 399,
        read_bytes: u64::MAX - 1,
        write_bytes: u64::MAX - 2,
        new_file_name: "new.txt".to_string(),
        deleted: deleted,
        encrypted: encrypted,
        continued: continued,
        previous_session_id: u64::MAX - 3,
        server_guid: SERVER_GUID,
        min_write_offset: 0x2_0000_0001,
        set_file_size: 0x1_0000_0002,
        rename_replaces: rename_replaces,
        create_options: 0x8000_2003,
        file_attributes: 0x8000_0024,
        server_flags: 0x8000_8005,
    })
}

fn nfs() -> RawEventBody {
    network_body!(Nfs {
        read_files: texts(&["read-a", "read-b"]),
        write_files: texts(&["write-a"]),
        part: 401,
    })
}

fn bootp() -> RawEventBody {
    network_body!(Bootp {
        op: 1,
        htype: 2,
        hops: 3,
        xid: 411,
        ciaddr: ip("192.0.2.11"),
        yiaddr: ip("192.0.2.12"),
        siaddr: ip("192.0.2.13"),
        giaddr: ip("192.0.2.14"),
        chaddr: vec![0, 1, 2, 3, 4, 5],
        sname: "boot-server".to_string(),
        file: "boot-file".to_string(),
    })
}

fn dhcp() -> RawEventBody {
    network_body!(Dhcp {
        msg_type: 5,
        ciaddr: ip("192.0.2.21"),
        yiaddr: ip("192.0.2.22"),
        siaddr: ip("192.0.2.23"),
        giaddr: ip("192.0.2.24"),
        subnet_mask: ip("255.255.255.0"),
        router: vec![ip("192.0.2.25")],
        domain_name_server: vec![ip("192.0.2.26"), ip("192.0.2.27")],
        req_ip_addr: ip("192.0.2.28"),
        lease_time: 421,
        server_id: ip("192.0.2.29"),
        param_req_list: vec![1, 3],
        message: "dhcp-message".to_string(),
        renewal_time: 422,
        rebinding_time: 423,
        class_id: b"class".to_vec(),
        client_id_type: 7,
        client_id: vec![6, 7, 8],
        options: vec![(61, vec![9, 10]), (77, vec![11])],
    })
}

fn radius() -> RawEventBody {
    network_body!(Radius {
        id: 1,
        code: 2,
        resp_code: 3,
        auth: "auth".to_string(),
        resp_auth: "resp-auth".to_string(),
        user_name: b"radius-user".to_vec(),
        user_passwd: b"radius-password".to_vec(),
        chap_passwd: b"chap-password".to_vec(),
        nas_ip: ip("192.0.2.31"),
        nas_port: 431,
        state: b"state".to_vec(),
        nas_id: b"nas-id".to_vec(),
        nas_port_type: 432,
        message: "radius-message".to_string(),
    })
}

fn icmp() -> RawEventBody {
    RawEventBody::Icmp(raw_event::Icmp {
        orig_addr: ip("192.0.2.1"),
        resp_addr: ip("2001:db8::2"),
        proto: 1,
        start_time: 1_700_000_000_000_000_001,
        duration: 1_234_567,
        orig_pkts: 11,
        resp_pkts: 12,
        orig_l2_bytes: 1301,
        resp_l2_bytes: 1402,
        icmp_type: 8,
        icmp_code: 3,
        id: 441,
        seq_num: 442,
        data_len: 443,
        payload: b"ping".to_vec(),
        origin: origin(),
    })
}

fn arp() -> RawEventBody {
    RawEventBody::Arp(raw_event::Arp {
        start_time: 1_700_000_000_000_000_001,
        op: 2,
        sender_mac: [0, 1, 2, 3, 4, 5],
        sender_ip: ip("192.0.2.1"),
        target_mac: [6, 7, 8, 9, 10, 11],
        target_ip: ip("2001:db8::2"),
        eth_src_mac: Some([12, 13, 14, 15, 16, 17]),
        eth_dst_mac: Some([18, 19, 20, 21, 22, 23]),
        gratuitous: true,
        origin: origin(),
    })
}

/// Returns one filled body of each of the 21 network kinds, each with a
/// `channel_vlan` and a `vlan` of its own.
pub(super) fn network_bodies() -> Vec<RawEventBody> {
    let mut bodies = vec![
        conn(),
        dns_with_flags([true, false, true, false, true, false]),
        malformed_dns(),
        http(),
        rdp(),
        smtp(),
        ntlm(),
        kerberos(),
        ssh(),
        dce_rpc(),
        ftp(),
        mqtt(),
        ldap(),
        tls(),
        smb_with_flags([true, false, true, true]),
        nfs(),
        bootp(),
        dhcp(),
        radius(),
        icmp(),
        arp(),
    ];
    for (body, offset) in bodies.iter_mut().zip(0..) {
        let origin = origin_mut(body);
        origin.channel_vlan = Some(FIRST_CHANNEL_VLAN + offset);
        origin.vlan = Some(FIRST_VLAN + offset);
    }
    bodies
}

/// Returns the bodies that, with those of [`network_bodies`] and of
/// [`unknown_smb_and_dce_rpc`], tell apart the flags of the kinds that have
/// several: any two flags of a kind differ in one of its bodies.
pub(super) fn flag_variants() -> Vec<RawEventBody> {
    vec![
        dns_with_flags([false, true, true, false, false, true]),
        dns_with_flags([false, false, false, true, true, true]),
        smb_with_flags([false, true, true, false]),
    ]
}

/// Returns an SMB body and a DCE/RPC body whose fields about writes, about the
/// open and about the pipe all have their unknown value: that of a DCE/RPC
/// record over TCP.
pub(super) fn unknown_smb_and_dce_rpc() -> [RawEventBody; 2] {
    let mut bodies = [smb_with_flags([true, false, false, false]), dce_rpc()];
    for body in &mut bodies {
        match body {
            RawEventBody::Smb(smb) => {
                smb.min_write_offset = u64::MAX;
                smb.set_file_size = u64::MAX;
                smb.create_options = 0;
                smb.file_attributes = 0;
                smb.server_flags = 0;
            }
            RawEventBody::DceRpc(rpc) => {
                rpc.pipe.clear();
                rpc.session_id = 0;
                rpc.fid = [0; 16];
                rpc.server_guid = [0; 16];
            }
            other => panic!("neither SMB nor DCE/RPC: {other:?}"),
        }
    }
    bodies
}

/// A field of a network body that holds a number and stores its unknown value
/// like any other.
pub(super) struct NumberField {
    /// The kind whose body has the field.
    pub(super) kind: RawEventKind,
    /// The display name of the triage attribute that reads the field.
    pub(super) attr: &'static str,
    /// The value in the body of [`network_bodies`].
    pub(super) filled: u64,
    /// The value that stands for "unknown".
    pub(super) unknown: u64,
    /// The maximum of the field's type.
    pub(super) max: u64,
    /// Sets the field of a body of `kind`.
    pub(super) set: fn(&mut RawEventBody, u64),
}

/// Expands to the [`NumberField`] `$field`, of type `$type`, of kind `$kind`.
macro_rules! number_field {
    ($kind:ident, $field:ident: $type:ty, $attr:expr, $filled:expr, $unknown:expr) => {
        NumberField {
            kind: RawEventKind::$kind,
            attr: $attr,
            filled: $filled,
            unknown: $unknown,
            max: <$type>::MAX as u64, // `u32` or `u64`, so lossless; `From` is not const.
            set: |body, value| {
                let RawEventBody::$kind(body) = body else {
                    panic!("not the kind of the field: {body:?}");
                };
                body.$field = value.try_into().expect("fits the field");
            },
        }
    };
}

/// Every part number and count of omitted entries, and the numbers of SMB and
/// DCE/RPC bodies about writes, about the open and about the pipe.
pub(super) const NUMBER_FIELDS: [NumberField; 13] = [
    number_field!(Ftp, part: u32, "Part Number", 366, 1),
    number_field!(Nfs, part: u32, "Part Number", 401, 1),
    number_field!(DceRpc, omitted_contexts: u64, "Omitted Presentation Contexts", 358, 0),
    number_field!(DceRpc, omitted_requests: u64, "Omitted Requests", 359, 0),
    number_field!(Ldap, omitted_operations: u64, "Omitted Operations", 374, 0),
    number_field!(Mqtt, omitted_subscriptions: u64, "Omitted Subscriptions", 346, 0),
    number_field!(Http, omitted_files: u64, "Omitted Files", 333, 0),
    number_field!(DceRpc, session_id: u64, "Session ID", 0x4000_0000_0042, 0),
    number_field!(Smb, min_write_offset: u64, "Lowest Write Offset", 0x2_0000_0001, u64::MAX),
    number_field!(Smb, set_file_size: u64, "New File Size", 0x1_0000_0002, u64::MAX),
    number_field!(Smb, create_options: u32, "Create Options", 0x8000_2003, 0),
    number_field!(Smb, file_attributes: u32, "File Attributes", 0x8000_0024, 0),
    number_field!(Smb, server_flags: u32, "Server Flags", 0x8000_8005, 0),
];

/// Returns the filled body of `kind`.
pub(super) fn body_of(kind: RawEventKind) -> RawEventBody {
    network_bodies()
        .into_iter()
        .find(|body| kind_of(body) == kind)
        .expect("a network kind")
}

/// Returns the origin of a network body.
pub(super) fn origin_mut(body: &mut RawEventBody) -> &mut CaptureOrigin {
    match body {
        RawEventBody::Conn(b) => &mut b.origin,
        RawEventBody::Dns(b) => &mut b.origin,
        RawEventBody::MalformedDns(b) => &mut b.origin,
        RawEventBody::Http(b) => &mut b.origin,
        RawEventBody::Rdp(b) => &mut b.origin,
        RawEventBody::Smtp(b) => &mut b.origin,
        RawEventBody::Ntlm(b) => &mut b.origin,
        RawEventBody::Kerberos(b) => &mut b.origin,
        RawEventBody::Ssh(b) => &mut b.origin,
        RawEventBody::DceRpc(b) => &mut b.origin,
        RawEventBody::Ftp(b) => &mut b.origin,
        RawEventBody::Mqtt(b) => &mut b.origin,
        RawEventBody::Ldap(b) => &mut b.origin,
        RawEventBody::Tls(b) => &mut b.origin,
        RawEventBody::Smb(b) => &mut b.origin,
        RawEventBody::Nfs(b) => &mut b.origin,
        RawEventBody::Bootp(b) => &mut b.origin,
        RawEventBody::Dhcp(b) => &mut b.origin,
        RawEventBody::Radius(b) => &mut b.origin,
        RawEventBody::Icmp(b) => &mut b.origin,
        RawEventBody::Arp(b) => &mut b.origin,
        other => panic!("not a network body: {other:?}"),
    }
}
