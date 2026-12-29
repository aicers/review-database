//! Synthetic detection events shared by the event tests.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use jiff::Timestamp;
use review_protocol::types::{
    ClusterInflowSurgeDetail, ClusterNoveltyDetail, ClusterShape, DayTotal, Detail, DetectionEvent,
    DetectionModel, DeviatingSlot, DeviationBasis, DeviationHistory, DeviceHistory, EndpointRole,
    EventCategory, FarOutlierDetail, HostStateChange, HostStateChangeDetail, PortScanDetail,
    PrimarySubject, RawEventBody, RawEventKind, RelatedIp, RepeatedOutlierDetail,
    RepresentativeEvent, RuleCandidate, RuleLikeness, RuleMember, ScenarioGroupBy,
    ScenarioMatchDetail, ScenarioMethod, SignatureSource, SlotDeviation, Target, ThreatRole,
    TimeOfWeekDeviationDetail, TimeSeriesFirstSeenDetail, TimeWindow, WindowClusterShiftDetail,
    encode_network_series,
    raw_event::{
        self, AuditRecord, CaptureOrigin, CollectionMode, EndpointHeader, EventData,
        HostStateValue, LogField, LogValue, NetStateSource, OsFamily,
    },
};
use uuid::Uuid;

use super::{DetectionEventStamp, StoredDetectionEvent, record};
use crate::{ModelInstance, Store, test::DbGuard};

/// The sensor most fixtures name.
pub(crate) const SENSOR: &str = "sensor-1";

/// The endpoint id of the endpoint fixtures.
pub(crate) const ENDPOINT_ID: Uuid = Uuid::from_u128(0x0f1e_2d3c_4b5a_6978_8796_a5b4_c3d2_e1f0);

/// The sensor of an event about [`ENDPOINT_ID`]: its lowercase hyphenated
/// form.
pub(crate) fn endpoint_sensor() -> String {
    ENDPOINT_ID.to_string()
}

/// A country lookup with fixed answers; an address it does not know is
/// [`crate::COUNTRY_CODE_UNKNOWN`].
#[derive(Default)]
pub(crate) struct FakeCountryLookup {
    pub(crate) codes: HashMap<IpAddr, [u8; 2]>,
}

impl crate::geo::CountryLookup for FakeCountryLookup {
    fn lookup_country_code(&self, addr: IpAddr) -> [u8; 2] {
        self.codes
            .get(&addr)
            .copied()
            .unwrap_or(crate::util::COUNTRY_CODE_UNKNOWN)
    }
}

pub(crate) fn setup_store() -> (DbGuard<'static>, Arc<Store>) {
    let permit = crate::test::acquire_db_permit();
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::new(db_dir.path(), backup_dir.path(), None).unwrap());
    (permit, store)
}

pub(crate) fn setup_store_with_lookup(lookup: FakeCountryLookup) -> (DbGuard<'static>, Arc<Store>) {
    let permit = crate::test::acquire_db_permit();
    let db_dir = tempfile::tempdir().unwrap();
    let backup_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::new_with_country_lookup(db_dir.path(), backup_dir.path(), Some(Arc::new(lookup)))
            .unwrap(),
    );
    (permit, store)
}

pub(crate) fn ip(text: &str) -> IpAddr {
    text.parse().expect("a test address")
}

pub(crate) fn at(nanos: i64) -> Timestamp {
    crate::timestamp::from_i64_nanos(nanos).expect("i64 nanoseconds fit a timestamp")
}

/// 2026-01-02T03:04:05Z.
pub(crate) fn time() -> Timestamp {
    crate::test::utc(2026, 1, 2, 3, 4, 5)
}

/// The customer of [`stamp`]; its four bytes all differ, which the
/// stored-format tests rely on.
pub(crate) const STAMP_CUSTOMER: u32 = 0x0102_0304;

pub(crate) fn stamp() -> DetectionEventStamp {
    DetectionEventStamp {
        engine_instance: ModelInstance {
            node_id: 1,
            agent_key: "semi-supervised".to_string(),
        },
        customer_id: STAMP_CUSTOMER,
        clustering_model_id: None,
        trained_at: Some(crate::test::utc(2025, 12, 1, 0, 0, 0)),
        installed_version: Some("1.2.3".to_string()),
        installed_commit: Some("0123abcd".to_string()),
        config_revision: Some(7),
        clustering_model_type: None,
    }
}

/// [`stamp`] with `customer_id` as the customer.
pub(crate) fn stamp_of_customer(customer_id: u32) -> DetectionEventStamp {
    DetectionEventStamp {
        customer_id,
        ..stamp()
    }
}

pub(crate) fn conn_body(orig: IpAddr, resp: IpAddr) -> RawEventBody {
    RawEventBody::Conn(raw_event::Conn {
        orig_addr: orig,
        orig_port: 46378,
        resp_addr: resp,
        resp_port: 80,
        proto: 6,
        conn_state: "SF".to_string(),
        start_time: 1_700_000_000_000_000_000,
        duration: 1_234_567,
        service: "http".to_string(),
        orig_bytes: 77,
        resp_bytes: 295,
        orig_pkts: 3,
        resp_pkts: 4,
        orig_l2_bytes: 200,
        resp_l2_bytes: 400,
        continued: false,
        orig_missed_bytes: 0,
        resp_missed_bytes: 0,
        origin: CaptureOrigin::default(),
    })
}

pub(crate) fn http_body(orig: IpAddr, resp: IpAddr) -> RawEventBody {
    RawEventBody::Http(raw_event::Http {
        orig_addr: orig,
        orig_port: 50000,
        resp_addr: resp,
        resp_port: 80,
        proto: 6,
        start_time: 1_700_000_000_000_000_000,
        duration: 10,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 100,
        resp_l2_bytes: 100,
        method: "GET".to_string(),
        host: "example.com".to_string(),
        uri: "/index.html".to_string(),
        referer: String::new(),
        version: "1.1".to_string(),
        user_agent: "synthetic-agent".to_string(),
        request_len: 0,
        response_len: 1024,
        status_code: 200,
        status_msg: "OK".to_string(),
        username: String::new(),
        password: String::new(),
        cookie: String::new(),
        content_encoding: String::new(),
        content_type: "text/html".to_string(),
        cache_control: String::new(),
        filenames: vec!["index.html".to_string()],
        mime_types: vec!["text/html".to_string()],
        body: b"synthetic body".to_vec(),
        state: String::new(),
        request_header_names: vec!["Host".to_string(), "User-Agent".to_string()],
        accept: "*/*".to_string(),
        connection: "keep-alive".to_string(),
        accept_encoding: String::new(),
        accept_language: String::new(),
        pragma: String::new(),
        file_sha256: Vec::new(),
        omitted_files: 0,
        origin: CaptureOrigin::default(),
    })
}

pub(crate) fn dns_body(orig: IpAddr, resp: IpAddr) -> RawEventBody {
    RawEventBody::Dns(raw_event::Dns {
        orig_addr: orig,
        orig_port: 10000,
        resp_addr: resp,
        resp_port: 53,
        proto: 17,
        start_time: 1_700_000_000_000_000_000,
        duration: 0,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 80,
        resp_l2_bytes: 120,
        query: "example.com".to_string(),
        trans_id: 1,
        rtt: 1,
        qclass: 1,
        qtype: 1,
        rcode: 0,
        aa_flag: false,
        tc_flag: false,
        rd_flag: true,
        ra_flag: true,
        ad_flag: false,
        cd_flag: false,
        answers: vec![
            raw_event::DnsResourceRecord {
                name: "example.com".to_string(),
                rtype: 1,
                class: 1,
                ttl: 60,
                data: raw_event::DnsRecordData::Address(ip("192.0.2.80")),
            },
            raw_event::DnsResourceRecord {
                name: "example.com".to_string(),
                rtype: 5,
                class: 1,
                ttl: 120,
                data: raw_event::DnsRecordData::Name("alias.example.com".to_string()),
            },
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
        origin: CaptureOrigin::default(),
    })
}

pub(crate) fn netflow5_body(src: IpAddr, dst: IpAddr) -> RawEventBody {
    RawEventBody::Netflow5(raw_event::Netflow5 {
        src_addr: src,
        dst_addr: dst,
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        input: 1,
        output: 2,
        d_pkts: 10,
        d_octets: 1500,
        first: 100,
        last: 200,
        src_port: 40000,
        dst_port: 443,
        tcp_flags: 0x18,
        prot: 6,
        tos: 0,
        src_as: 64512,
        dst_as: 64513,
        src_mask: 24,
        dst_mask: 24,
        sequence: 9,
        engine_type: 0,
        engine_id: 0,
        sampling_mode: 0,
        sampling_rate: 0,
    })
}

pub(crate) fn netflow9_body(orig: IpAddr, resp: IpAddr) -> RawEventBody {
    RawEventBody::Netflow9(raw_event::Netflow9 {
        sequence: 3,
        source_id: 5,
        template_id: 256,
        orig_addr: orig,
        orig_port: 40000,
        resp_addr: resp,
        resp_port: 8443,
        proto: 6,
        contents: "synthetic contents".to_string(),
    })
}

/// A Sysmon network-connect body. Its addresses are `source_ip` and
/// `destination_ip`, so it has no endpoint address.
pub(crate) fn network_connect_body(source: IpAddr, destination: IpAddr) -> RawEventBody {
    RawEventBody::NetworkConnect(raw_event::NetworkConnect {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        process_guid: "{guid}".to_string(),
        process_id: 4242,
        image: "C:\\synthetic.exe".to_string(),
        user: "user".to_string(),
        protocol: "tcp".to_string(),
        initiated: true,
        source_is_ipv6: false,
        source_ip: source,
        source_hostname: "src-host".to_string(),
        source_port: 50000,
        source_port_name: String::new(),
        destination_is_ipv6: false,
        destination_ip: destination,
        destination_hostname: "dst-host".to_string(),
        destination_port: 443,
        destination_port_name: "https".to_string(),
        endpoint: None,
    })
}

/// The detail of a detection of the scenario `id`.
pub(crate) fn scenario_detail(
    id: u128,
    method: ScenarioMethod,
    group_by: ScenarioGroupBy,
) -> ScenarioMatchDetail {
    ScenarioMatchDetail {
        scenario_id: Uuid::from_u128(id),
        scenario_revision: 3,
        scenario_name: "large upload".to_string(),
        method,
        field: (method != ScenarioMethod::EventCount).then(|| "orig_bytes".to_string()),
        group_by,
        timespan_secs: 600,
        threshold: 40,
        observed: 100,
        observed_capped: method == ScenarioMethod::ValueCount,
        record_count: 7,
        truncated_related_ips: 2,
        repeated: group_by == ScenarioGroupBy::Pair,
    }
}

/// A well-formed detection of a scenario on `Conn` records, made from
/// `detail`, which gives the model: a threat scenario has a category and a
/// policy scenario none.
///
/// Its host is 10.0.0.1 and its related IP 198.51.100.7. The host is the source
/// and the actor, unless the scenario groups by destination.
pub(crate) fn scenario_event(detail: Detail) -> DetectionEvent {
    let (Detail::ScenarioMatch(scenario) | Detail::PolicyScenarioMatch(scenario)) = &detail else {
        panic!("not the detail of a scenario: {detail:?}");
    };
    let (role, peer) = match scenario.group_by {
        ScenarioGroupBy::Source | ScenarioGroupBy::Pair => {
            (ThreatRole::Actor, EndpointRole::Destination)
        }
        ScenarioGroupBy::Destination => (ThreatRole::Target, EndpointRole::Source),
    };
    let host = PrimarySubject::Host {
        ip: ip("10.0.0.1"),
        role,
    };
    let event = DetectionEvent {
        detection_model: detail.detection_model(),
        raw_event_kind: RawEventKind::Conn,
        category: matches!(detail, Detail::ScenarioMatch(_)).then_some(EventCategory::Exfiltration),
        score: 2.5,
        detail,
        site: Some("k3x9q0ab".to_string()),
        ..subject_event(host, vec![related("198.51.100.7", peer)])
    };
    event.validate().expect("the event is well-formed");
    event
}

/// The host header of an endpoint record from [`ENDPOINT_ID`], with the
/// addresses `ips` and the default route address `default_route_ip`.
pub(crate) fn endpoint_header(ips: &[&str], default_route_ip: Option<&str>) -> EndpointHeader {
    EndpointHeader {
        endpoint_id: ENDPOINT_ID,
        stream: Uuid::from_u128(0x1111),
        seq: 42,
        event_time: 1_700_000_000_000_000_000,
        collected_at: 1_700_000_000_500_000_000,
        clock_offset: None,
        hostname: "endpoint-host".to_string(),
        ips: ips.iter().map(|addr| ip(addr)).collect(),
        default_route_ip: default_route_ip.map(ip),
        net_state_source: NetStateSource::Observed,
        os_family: OsFamily::Windows,
        os_version: "10.0.19045".to_string(),
        collection_mode: CollectionMode::Extended,
        process_key: None,
        schema: 1,
    }
}

/// The addresses of the host header of [`header_bodies`].
pub(crate) const HEADER_IPS: [&str; 2] = ["10.20.0.5", "2001:db8:20::5"];

/// The default route address of the host header of [`header_bodies`].
pub(crate) const HEADER_DEFAULT_ROUTE: &str = "10.20.0.1";

fn header() -> EndpointHeader {
    endpoint_header(&HEADER_IPS, Some(HEADER_DEFAULT_ROUTE))
}

/// A Sysmon network-connect body with a host header, whose `source_ip` and
/// `destination_ip` are header addresses.
pub(crate) fn network_connect_body_with_header() -> RawEventBody {
    let RawEventBody::NetworkConnect(mut body) =
        network_connect_body(ip(HEADER_IPS[0]), ip(HEADER_DEFAULT_ROUTE))
    else {
        unreachable!("network_connect_body returns a NetworkConnect body")
    };
    body.endpoint = Some(header());
    RawEventBody::NetworkConnect(body)
}

pub(crate) fn process_create_body(logon_id_full: Option<u64>) -> raw_event::ProcessCreate {
    raw_event::ProcessCreate {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        process_guid: "{process}".to_string(),
        process_id: 100,
        image: "C:\\synthetic.exe".to_string(),
        file_version: "1.0".to_string(),
        description: "synthetic".to_string(),
        product: "product".to_string(),
        company: "company".to_string(),
        original_file_name: "synthetic.exe".to_string(),
        command_line: "synthetic.exe /run".to_string(),
        current_directory: "C:\\".to_string(),
        user: "user".to_string(),
        logon_guid: "{logon}".to_string(),
        logon_id: u32::MAX,
        terminal_session_id: 1,
        integrity_level: "High".to_string(),
        hashes: vec!["SHA256=00".to_string()],
        parent_process_guid: "{parent}".to_string(),
        parent_process_id: 99,
        parent_image: "C:\\parent.exe".to_string(),
        parent_command_line: "parent.exe".to_string(),
        parent_user: "user".to_string(),
        endpoint: logon_id_full.map(|_| header()),
        logon_id_full,
    }
}

pub(crate) fn driver_load_body() -> raw_event::DriverLoad {
    raw_event::DriverLoad {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        image_loaded: "C:\\driver.sys".to_string(),
        hashes: vec!["SHA256=01".to_string(), "MD5=02".to_string()],
        signed: true,
        signature: "Vendor".to_string(),
        signature_status: "Valid".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn create_remote_thread_body() -> raw_event::CreateRemoteThread {
    raw_event::CreateRemoteThread {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        source_process_guid: "{source}".to_string(),
        source_process_id: 11,
        source_image: "C:\\source.exe".to_string(),
        target_process_guid: "{target}".to_string(),
        target_process_id: 12,
        target_image: "C:\\target.exe".to_string(),
        new_thread_id: 13,
        start_address: "0x7ff0".to_string(),
        start_module: "kernel32.dll".to_string(),
        start_function: "LoadLibraryW".to_string(),
        source_user: "source-user".to_string(),
        target_user: "target-user".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn raw_access_read_body() -> raw_event::RawAccessRead {
    raw_event::RawAccessRead {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        process_guid: "{process}".to_string(),
        process_id: 21,
        image: "C:\\reader.exe".to_string(),
        device: "\\Device\\HarddiskVolume2".to_string(),
        user: "user".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn process_access_body() -> raw_event::ProcessAccess {
    raw_event::ProcessAccess {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        source_process_guid: "{source}".to_string(),
        source_process_id: 31,
        source_thread_id: 32,
        source_image: "C:\\source.exe".to_string(),
        target_process_guid: "{target}".to_string(),
        target_process_id: 33,
        target_image: "C:\\lsass.exe".to_string(),
        granted_access: 0x1_0000_1010,
        call_trace: "ntdll.dll+9d204".to_string(),
        source_user: "source-user".to_string(),
        target_user: "target-user".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn registry_object_add_del_body() -> raw_event::RegistryObjectAddDel {
    raw_event::RegistryObjectAddDel {
        agent_name: "agent".to_string(),
        agent_id: "agent-id".to_string(),
        event_type: "CreateKey".to_string(),
        process_guid: "{process}".to_string(),
        process_id: 41,
        image: "C:\\reg.exe".to_string(),
        target_object: "HKLM\\Software\\Synthetic".to_string(),
        user: "user".to_string(),
        endpoint: Some(header()),
    }
}

/// A Windows event log body with every optional field set.
pub(crate) fn windows_event_log_body() -> raw_event::WindowsEventLog {
    raw_event::WindowsEventLog {
        channel: Some("Security".to_string()),
        provider: Some("Microsoft-Windows-Security-Auditing".to_string()),
        event_id: Some(4624),
        version: Some(2),
        level: Some(4),
        task: Some(12544),
        opcode: Some(0),
        keywords: Some(0x8020_0000_0000_0000),
        record_id: Some(123_456_789_012),
        computer: Some("endpoint-host".to_string()),
        user_sid: Some("S-1-5-18".to_string()),
        event_data: Some(vec![
            EventData {
                name: Some("TargetUserName".to_string()),
                value: "alice".to_string(),
            },
            EventData {
                name: None,
                value: "line 1\n\tline 2".to_string(),
            },
            EventData {
                name: Some("Empty".to_string()),
                value: String::new(),
            },
        ]),
        user_data_xml: Some("<UserData/>".to_string()),
        endpoint: header(),
    }
}

pub(crate) fn text_field(name: &str, value: &str) -> LogField {
    LogField {
        name: name.to_string(),
        value: LogValue::Text(value.to_string()),
    }
}

pub(crate) fn bytes_field(name: &str, value: &[u8]) -> LogField {
    LogField {
        name: name.to_string(),
        value: LogValue::Bytes(value.to_vec()),
    }
}

pub(crate) fn journald_body() -> raw_event::Journald {
    raw_event::Journald {
        fields: Some(vec![
            text_field("MESSAGE", "session opened"),
            bytes_field("_BOOT_ID", &[0x0a, 0xbc, 0xff]),
            bytes_field("EMPTY", &[]),
        ]),
        endpoint: header(),
    }
}

pub(crate) fn auditd_body() -> raw_event::Auditd {
    raw_event::Auditd {
        serial: Some(9001),
        records: Some(vec![
            AuditRecord {
                record_type: "SYSCALL".to_string(),
                fields: vec![text_field("arch", "c000003e"), text_field("syscall", "59")],
            },
            AuditRecord {
                record_type: "EOE".to_string(),
                fields: Vec::new(),
            },
        ]),
        endpoint: header(),
    }
}

pub(crate) fn sysmon_service_state_change_body() -> raw_event::SysmonServiceStateChange {
    raw_event::SysmonServiceStateChange {
        agent_name: "service-agent".to_string(),
        agent_id: "service-agent-id".to_string(),
        state: "Started".to_string(),
        version: "15.15".to_string(),
        schema_version: "4.90".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn sysmon_config_change_body() -> raw_event::SysmonConfigChange {
    raw_event::SysmonConfigChange {
        agent_name: "config-agent".to_string(),
        agent_id: "config-agent-id".to_string(),
        configuration: "C:\\sysmon.xml".to_string(),
        configuration_file_hash: "SHA256=abcdef".to_string(),
        endpoint: Some(header()),
    }
}

pub(crate) fn sysmon_error_body() -> raw_event::SysmonError {
    raw_event::SysmonError {
        agent_name: "error-agent".to_string(),
        agent_id: "error-agent-id".to_string(),
        id: "255".to_string(),
        description: "error description\n\tdetail".to_string(),
        endpoint: Some(header()),
    }
}

/// An AMSI body with every optional field set.
pub(crate) fn amsi_body() -> raw_event::Amsi {
    raw_event::Amsi {
        app_name: "PowerShell".to_string(),
        app_family: "script".to_string(),
        content_name: Some("script.ps1".to_string()),
        session: Some(u64::MAX),
        process_id: Some(u32::MAX),
        process_start_time: Some(-123),
        process_image: Some("C:\\powershell.exe".to_string()),
        user_sid: Some("S-1-5-18".to_string()),
        content_state: "captured".to_string(),
        content_text: Some("Write-Host 'hello'\n\t".to_string()),
        content_bytes: Some(vec![0x00, 0x7f, 0xab]),
        original_size: u64::MAX - 1,
        truncated: true,
        content_sha256: "content-hash".to_string(),
        stored_sha256: Some("stored-hash".to_string()),
        suppressed_count: Some(u64::MAX - 2),
        provider_dropped: u64::MAX - 3,
        endpoint: header(),
    }
}

/// An ETW body with every optional field set.
pub(crate) fn etw_body() -> raw_event::Etw {
    raw_event::Etw {
        provider: "Microsoft-Windows-Synthetic".to_string(),
        provider_guid: Uuid::from_u128(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00),
        event_id: u16::MAX,
        version: u8::MAX,
        level: 4,
        opcode: 2,
        task: 1234,
        keywords: u64::MAX,
        process_id: u32::MAX,
        thread_id: u32::MAX - 1,
        process_start_time: Some(-456),
        process_image: Some("C:\\provider.exe".to_string()),
        properties: vec![
            text_field("Message", "line 1\n\tline 2"),
            bytes_field("Bytes", &[0x00, 0x7f, 0xab]),
            text_field("Empty", ""),
            bytes_field("EmptyBytes", &[]),
            text_field("", "unnamed"),
        ],
        endpoint: header(),
    }
}

/// The `local_ip` and the `remote_ip` of the `MacosNetwork` body of
/// [`macos_bodies`]. Neither is an address of its host header.
pub(crate) const MACOS_NETWORK_IPS: [&str; 2] = ["192.0.2.10", "2001:db8:30::7"];

/// The flow ID of the `MacosNetwork` fixtures.
const FLOW_ID: Uuid = Uuid::from_u128(0xabcd_ef01_2345_4678_89ab_cdef_0123_4567);

/// A body of each of the five macOS kinds, with every field set. Fields of one
/// body and one type hold different values, but for its booleans.
#[allow(clippy::too_many_lines)] // One literal per kind.
pub(crate) fn macos_bodies() -> [RawEventBody; 5] {
    let text = |value: &str| Some(value.to_string());
    [
        RawEventBody::MacosProcessExec(raw_event::MacosProcessExec {
            action: "exec".to_string(),
            process_id: Some(u32::MAX),
            image: text("/bin/zsh"),
            signing_id: text("com.apple.zsh"),
            team_id: text("TEAM000001"),
            platform_binary: Some(true),
            user_id: Some(501),
            user: text("alice"),
            command_line: text("zsh -c echo a b"),
            args: vec!["zsh".to_string(), "-c".to_string(), "echo a b".to_string()],
            args_truncated: Some(false),
            current_directory: text("/Users/alice"),
            script_path: text("/tmp/run me.sh"),
            tty: text("/dev/ttys001"),
            cdhash: text("cd01"),
            sha256: text("5a02"),
            quarantined: Some(true),
            previous_process_key: Some(vec![0x00, 0x7f, 0xab]),
            parent_process_key: Some((0xf0..=0xff).collect()),
            parent_process_id: Some(400),
            parent_image: text("/sbin/launchd"),
            parent_command_line: text("launchd --user"),
            responsible_process_key: Some(vec![0xde, 0xad]),
            responsible_image: text("/Applications/Terminal.app"),
            endpoint: header(),
        }),
        RawEventBody::MacosProcessExit(raw_event::MacosProcessExit {
            action: "exit".to_string(),
            process_id: Some(601),
            image: text("/usr/bin/true"),
            signing_id: text("com.apple.true"),
            team_id: text("TEAM000002"),
            platform_binary: Some(false),
            user_id: Some(502),
            user: text("bob"),
            exit_code: Some(-1),
            signal: Some(9),
            endpoint: header(),
        }),
        RawEventBody::MacosFile(raw_event::MacosFile {
            action: "rename".to_string(),
            process_id: Some(602),
            image: text("/bin/mv"),
            signing_id: text("com.apple.mv"),
            team_id: text("TEAM000003"),
            platform_binary: Some(true),
            user_id: Some(503),
            user: text("carol"),
            target_filename: text("/tmp/new name"),
            previous_filename: text("/tmp/old name"),
            endpoint: header(),
        }),
        RawEventBody::MacosNetwork(raw_event::MacosNetwork {
            action: "connect".to_string(),
            flow_id: FLOW_ID,
            process_id: Some(603),
            image: text("/usr/bin/curl"),
            signing_id: text("com.apple.curl"),
            team_id: text("TEAM000004"),
            platform_binary: Some(true),
            user_id: Some(504),
            user: text("dave"),
            via_process_id: Some(604),
            via_image: text("/usr/libexec/nsurlsessiond"),
            protocol: Some(17),
            initiated: Some(false),
            local_ip: Some(ip(MACOS_NETWORK_IPS[0])),
            local_port: Some(u16::MAX),
            remote_ip: Some(ip(MACOS_NETWORK_IPS[1])),
            remote_port: Some(443),
            remote_hostname: text("host.example"),
            dns_query: text("query.example"),
            dns_count: Some(3),
            ended_at: Some(1_700_000_000_123_456_789),
            bytes_in: Some(u64::MAX),
            bytes_out: Some(u64::MAX - 1),
            endpoint: header(),
        }),
        RawEventBody::MacosEvent(raw_event::MacosEvent {
            senta_kind: 1205,
            event: "login".to_string(),
            process_id: Some(605),
            image: text("/usr/bin/login"),
            signing_id: text("com.apple.login"),
            team_id: text("TEAM000005"),
            platform_binary: Some(false),
            user_id: Some(505),
            user: text("erin"),
            submitter_image: text("/usr/libexec/logind"),
            fields: vec![
                text_field("path", "/first"),
                bytes_field("raw", &[0x00, 0x7f, 0xab]),
                text_field("path", "/second one"),
                text_field("empty", ""),
            ],
            endpoint: header(),
        }),
    ]
}

/// A body of each of the five macOS kinds, with every optional field absent,
/// the lists empty, and unknown words and numbers in the required fields.
pub(crate) fn macos_bodies_without_optional_fields() -> [RawEventBody; 5] {
    let action = || "future-action".to_string();
    [
        RawEventBody::MacosProcessExec(raw_event::MacosProcessExec {
            action: action(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            command_line: None,
            args: Vec::new(),
            args_truncated: None,
            current_directory: None,
            script_path: None,
            tty: None,
            cdhash: None,
            sha256: None,
            quarantined: None,
            previous_process_key: None,
            parent_process_key: None,
            parent_process_id: None,
            parent_image: None,
            parent_command_line: None,
            responsible_process_key: None,
            responsible_image: None,
            endpoint: header(),
        }),
        RawEventBody::MacosProcessExit(raw_event::MacosProcessExit {
            action: action(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            exit_code: None,
            signal: None,
            endpoint: header(),
        }),
        RawEventBody::MacosFile(raw_event::MacosFile {
            action: action(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            target_filename: None,
            previous_filename: None,
            endpoint: header(),
        }),
        RawEventBody::MacosNetwork(raw_event::MacosNetwork {
            action: action(),
            flow_id: FLOW_ID,
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            via_process_id: None,
            via_image: None,
            protocol: None,
            initiated: None,
            local_ip: None,
            local_port: None,
            remote_ip: None,
            remote_port: None,
            remote_hostname: None,
            dns_query: None,
            dns_count: None,
            ended_at: None,
            bytes_in: None,
            bytes_out: None,
            endpoint: header(),
        }),
        RawEventBody::MacosEvent(raw_event::MacosEvent {
            senta_kind: u16::MAX,
            event: "future-event".to_string(),
            process_id: None,
            image: None,
            signing_id: None,
            team_id: None,
            platform_binary: None,
            user_id: None,
            user: None,
            submitter_image: None,
            fields: Vec::new(),
            endpoint: header(),
        }),
    ]
}

/// A body of each of the five macOS kinds, with every optional field present
/// and holding the empty string, `false`, 0 or its like, and the lists empty.
pub(crate) fn macos_bodies_with_empty_values() -> [RawEventBody; 5] {
    let text = || Some(String::new());
    [
        RawEventBody::MacosProcessExec(raw_event::MacosProcessExec {
            action: String::new(),
            process_id: Some(0),
            image: text(),
            signing_id: text(),
            team_id: text(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: text(),
            command_line: text(),
            args: Vec::new(),
            args_truncated: Some(false),
            current_directory: text(),
            script_path: text(),
            tty: text(),
            cdhash: text(),
            sha256: text(),
            quarantined: Some(false),
            previous_process_key: Some(Vec::new()),
            parent_process_key: Some(Vec::new()),
            parent_process_id: Some(0),
            parent_image: text(),
            parent_command_line: text(),
            responsible_process_key: Some(Vec::new()),
            responsible_image: text(),
            endpoint: header(),
        }),
        RawEventBody::MacosProcessExit(raw_event::MacosProcessExit {
            action: String::new(),
            process_id: Some(0),
            image: text(),
            signing_id: text(),
            team_id: text(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: text(),
            exit_code: Some(0),
            signal: Some(0),
            endpoint: header(),
        }),
        RawEventBody::MacosFile(raw_event::MacosFile {
            action: String::new(),
            process_id: Some(0),
            image: text(),
            signing_id: text(),
            team_id: text(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: text(),
            target_filename: text(),
            previous_filename: text(),
            endpoint: header(),
        }),
        RawEventBody::MacosNetwork(raw_event::MacosNetwork {
            action: String::new(),
            flow_id: Uuid::nil(),
            process_id: Some(0),
            image: text(),
            signing_id: text(),
            team_id: text(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: text(),
            via_process_id: Some(0),
            via_image: text(),
            protocol: Some(0),
            initiated: Some(false),
            local_ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            local_port: Some(0),
            remote_ip: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            remote_port: Some(0),
            remote_hostname: text(),
            dns_query: text(),
            dns_count: Some(0),
            ended_at: Some(0),
            bytes_in: Some(0),
            bytes_out: Some(0),
            endpoint: header(),
        }),
        RawEventBody::MacosEvent(raw_event::MacosEvent {
            senta_kind: 0,
            event: String::new(),
            process_id: Some(0),
            image: text(),
            signing_id: text(),
            team_id: text(),
            platform_binary: Some(false),
            user_id: Some(0),
            user: text(),
            submitter_image: text(),
            fields: Vec::new(),
            endpoint: header(),
        }),
    ]
}

/// A body of each kind that carries a host header: a Sysmon body whose
/// header is `Some`, and one of each kind added with the endpoint header.
pub(crate) fn header_bodies() -> Vec<RawEventBody> {
    let mut bodies = vec![
        RawEventBody::EndpointVerdict(endpoint_verdict_body()),
        RawEventBody::EndpointVerdict(raw_event::EndpointVerdict {
            record: Some(raw_event::EndpointVerdictRecord::ProcessCreate(Box::new(
                process_create_body(Some(1)),
            ))),
            ..endpoint_verdict_body()
        }),
        network_connect_body_with_header(),
        RawEventBody::ProcessCreate(process_create_body(Some(0x1_0000_0001))),
        RawEventBody::DriverLoad(driver_load_body()),
        RawEventBody::CreateRemoteThread(create_remote_thread_body()),
        RawEventBody::RawAccessRead(raw_access_read_body()),
        RawEventBody::ProcessAccess(process_access_body()),
        RawEventBody::RegistryObjectAddDel(registry_object_add_del_body()),
        RawEventBody::WindowsEventLog(windows_event_log_body()),
        RawEventBody::Journald(journald_body()),
        RawEventBody::SysmonServiceStateChange(sysmon_service_state_change_body()),
        RawEventBody::SysmonConfigChange(sysmon_config_change_body()),
        RawEventBody::SysmonError(sysmon_error_body()),
        RawEventBody::Amsi(amsi_body()),
        RawEventBody::Etw(etw_body()),
        RawEventBody::Auditd(auditd_body()),
    ];
    bodies.extend(macos_bodies());
    bodies
}

/// Returns a verdict with all scored fields present.
pub(crate) fn endpoint_verdict_body() -> raw_event::EndpointVerdict {
    raw_event::EndpointVerdict {
        verdict_id: ENDPOINT_ID,
        reason: raw_event::EndpointVerdictReason::from("not_sent"),
        pack_sha256: "pack-hash".into(),
        pack_version: 7,
        hog_revision: 8,
        rule: Some(raw_event::EndpointVerdictRule {
            source: "sigma_hq".into(),
            source_rule_id: "rule-id".into(),
            source_version: "rule-version".into(),
            title: "rule-title".into(),
            severity: "high".into(),
            author: Some("author".into()),
            license: Some("license".into()),
            techniques: vec!["T1234".into()],
            tactics: vec!["execution".into()],
        }),
        matched_kind: Some(1),
        matched_fields: vec!["Image".into()],
        value_truncated: Some(true),
        dedup_key: Some(vec![1, 2, 3]),
        process_guid: Some("process-guid".into()),
        parent_process_guid: Some("parent-guid".into()),
        image: Some("image".into()),
        target_filename: Some("target".into()),
        sha256: Some("sha256".into()),
        event_record_id: Some(9),
        record: None,
        record_truncated: Some(false),
        action: Some(raw_event::EndpointVerdictAction::from("none")),
        minute: None,
        dropped: Vec::new(),
        endpoint: header(),
    }
}

/// Returns one populated evidence record of every supported kind.
#[allow(clippy::too_many_lines)]
pub(crate) fn verdict_records() -> Vec<raw_event::EndpointVerdictRecord> {
    vec![
        raw_event::EndpointVerdictRecord::ProcessCreate(Box::new(raw_event::ProcessCreate {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            file_version: "sample".into(),
            description: "sample".into(),
            product: "sample".into(),
            company: "sample".into(),
            original_file_name: "sample".into(),
            command_line: "sample".into(),
            current_directory: "sample".into(),
            user: "sample".into(),
            logon_guid: "sample".into(),
            logon_id: 1,
            terminal_session_id: 1,
            integrity_level: "sample".into(),
            hashes: vec!["sample".into()],
            parent_process_guid: "sample".into(),
            parent_process_id: 1,
            parent_image: "sample".into(),
            parent_command_line: "sample".into(),
            parent_user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            logon_id_full: Some(1),
        })),
        raw_event::EndpointVerdictRecord::FileCreateTime(Box::new(raw_event::FileCreateTime {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            target_filename: "sample".into(),
            creation_utc_time: 1,
            previous_creation_utc_time: 1,
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::NetworkConnect(Box::new(raw_event::NetworkConnect {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            user: "sample".into(),
            protocol: "sample".into(),
            initiated: true,
            source_is_ipv6: true,
            source_ip: ip("192.0.2.1"),
            source_hostname: "sample".into(),
            source_port: 1,
            source_port_name: "sample".into(),
            destination_is_ipv6: true,
            destination_ip: ip("192.0.2.1"),
            destination_hostname: "sample".into(),
            destination_port: 1,
            destination_port_name: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::ProcessTerminate(Box::new(raw_event::ProcessTerminate {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::DriverLoad(Box::new(raw_event::DriverLoad {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            image_loaded: "sample".into(),
            hashes: vec!["sample".into()],
            signed: true,
            signature: "sample".into(),
            signature_status: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::ImageLoad(Box::new(raw_event::ImageLoad {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            image_loaded: "sample".into(),
            file_version: "sample".into(),
            description: "sample".into(),
            product: "sample".into(),
            company: "sample".into(),
            original_file_name: "sample".into(),
            hashes: vec!["sample".into()],
            signed: true,
            signature: "sample".into(),
            signature_status: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::CreateRemoteThread(Box::new(
            raw_event::CreateRemoteThread {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                source_process_guid: "sample".into(),
                source_process_id: 1,
                source_image: "sample".into(),
                target_process_guid: "sample".into(),
                target_process_id: 1,
                target_image: "sample".into(),
                new_thread_id: 1,
                start_address: "sample".into(),
                start_module: "sample".into(),
                start_function: "sample".into(),
                source_user: "sample".into(),
                target_user: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::RawAccessRead(Box::new(raw_event::RawAccessRead {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            device: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::ProcessAccess(Box::new(raw_event::ProcessAccess {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            source_process_guid: "sample".into(),
            source_process_id: 1,
            source_thread_id: 1,
            source_image: "sample".into(),
            target_process_guid: "sample".into(),
            target_process_id: 1,
            target_image: "sample".into(),
            granted_access: 1,
            call_trace: "sample".into(),
            source_user: "sample".into(),
            target_user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::FileCreate(Box::new(raw_event::FileCreate {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            target_filename: "sample".into(),
            creation_utc_time: 1,
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::RegistryObjectAddDel(Box::new(
            raw_event::RegistryObjectAddDel {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                event_type: "sample".into(),
                process_guid: "sample".into(),
                process_id: 1,
                image: "sample".into(),
                target_object: "sample".into(),
                user: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::RegistryValueSet(Box::new(raw_event::RegistryValueSet {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            event_type: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            target_object: "sample".into(),
            details: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::RegistryKeyRename(Box::new(
            raw_event::RegistryKeyRename {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                event_type: "sample".into(),
                process_guid: "sample".into(),
                process_id: 1,
                image: "sample".into(),
                target_object: "sample".into(),
                new_name: "sample".into(),
                user: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::FileCreateStreamHash(Box::new(
            raw_event::FileCreateStreamHash {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                process_guid: "sample".into(),
                process_id: 1,
                image: "sample".into(),
                target_filename: "sample".into(),
                creation_utc_time: 1,
                hash: vec!["sample".into()],
                contents: "sample".into(),
                user: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::PipeEvent(Box::new(raw_event::PipeEvent {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            event_type: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            pipe_name: "sample".into(),
            image: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::DnsQuery(Box::new(raw_event::DnsQuery {
            query_results: vec!["sample".into()],
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            query_name: "sample".into(),
            query_status: 1,
            image: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::FileDelete(Box::new(raw_event::FileDelete {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            user: "sample".into(),
            image: "sample".into(),
            target_filename: "sample".into(),
            hashes: vec!["sample".into()],
            is_executable: true,
            archived: true,
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::ProcessTamper(Box::new(raw_event::ProcessTamper {
            tamper_type: "sample".into(),
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            process_guid: "sample".into(),
            process_id: 1,
            image: "sample".into(),
            user: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::FileDeleteDetected(Box::new(
            raw_event::FileDeleteDetected {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                process_guid: "sample".into(),
                process_id: 1,
                user: "sample".into(),
                image: "sample".into(),
                target_filename: "sample".into(),
                hashes: vec!["sample".into()],
                is_executable: true,
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::SysmonServiceStateChange(Box::new(
            raw_event::SysmonServiceStateChange {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                state: "sample".into(),
                version: "sample".into(),
                schema_version: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::SysmonConfigChange(Box::new(
            raw_event::SysmonConfigChange {
                agent_name: "sample".into(),
                agent_id: "sample".into(),
                configuration: "sample".into(),
                configuration_file_hash: "sample".into(),
                endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
            },
        )),
        raw_event::EndpointVerdictRecord::SysmonError(Box::new(raw_event::SysmonError {
            agent_name: "sample".into(),
            agent_id: "sample".into(),
            id: "sample".into(),
            description: "sample".into(),
            endpoint: Some(endpoint_header(&["192.0.2.1"], None)),
        })),
        raw_event::EndpointVerdictRecord::WindowsEventLog(Box::new(raw_event::WindowsEventLog {
            channel: Some("sample".into()),
            provider: Some("sample".into()),
            event_id: Some(1),
            version: Some(1),
            level: Some(1),
            task: Some(1),
            opcode: Some(1),
            keywords: Some(1),
            record_id: Some(1),
            computer: Some("sample".into()),
            user_sid: Some("sample".into()),
            event_data: Some(vec![EventData {
                name: Some("field".into()),
                value: "sample".into(),
            }]),
            user_data_xml: Some("sample".into()),
            endpoint: endpoint_header(&["192.0.2.1"], None),
        })),
        raw_event::EndpointVerdictRecord::Journald(Box::new(raw_event::Journald {
            fields: Some(vec![text_field("field", "sample")]),
            endpoint: endpoint_header(&["192.0.2.1"], None),
        })),
        raw_event::EndpointVerdictRecord::Auditd(Box::new(raw_event::Auditd {
            serial: Some(1),
            records: Some(vec![AuditRecord {
                record_type: "SYSCALL".into(),
                fields: vec![text_field("field", "sample")],
            }]),
            endpoint: endpoint_header(&["192.0.2.1"], None),
        })),
        raw_event::EndpointVerdictRecord::Amsi(Box::new(raw_event::Amsi {
            app_name: "sample".into(),
            app_family: "sample".into(),
            content_name: Some("sample".into()),
            session: Some(1),
            process_id: Some(1),
            process_start_time: Some(1),
            process_image: Some("sample".into()),
            user_sid: Some("sample".into()),
            content_state: "sample".into(),
            content_text: Some("sample".into()),
            content_bytes: Some(vec![1]),
            original_size: 1,
            truncated: true,
            content_sha256: "sample".into(),
            stored_sha256: Some("sample".into()),
            suppressed_count: Some(1),
            provider_dropped: 1,
            endpoint: endpoint_header(&["192.0.2.1"], None),
        })),
    ]
}

/// Returns an ARP body with every optional field and every part of the origin
/// present.
pub(crate) fn arp_body(sender_ip: IpAddr, target_ip: IpAddr) -> RawEventBody {
    RawEventBody::Arp(raw_event::Arp {
        start_time: -123,
        op: 2,
        sender_mac: [0, 1, 2, 3, 4, 255],
        sender_ip,
        target_mac: [6, 7, 8, 9, 10, 254],
        target_ip,
        eth_src_mac: Some([12, 13, 14, 15, 16, 253]),
        eth_dst_mac: Some([18, 19, 20, 21, 22, 252]),
        gratuitous: true,
        origin: CaptureOrigin {
            input_port: "0000:3b:00.1".to_string(),
            channel_vlan: Some(300),
            vlan: Some(42),
        },
    })
}

/// Returns the kind of a body.
pub(crate) fn kind_of(body: &RawEventBody) -> RawEventKind {
    match body {
        RawEventBody::EndpointVerdict(_) => RawEventKind::EndpointVerdict,
        RawEventBody::Arp(_) => RawEventKind::Arp,
        RawEventBody::Conn(_) => RawEventKind::Conn,
        RawEventBody::Dns(_) => RawEventKind::Dns,
        RawEventBody::MalformedDns(_) => RawEventKind::MalformedDns,
        RawEventBody::Http(_) => RawEventKind::Http,
        RawEventBody::Rdp(_) => RawEventKind::Rdp,
        RawEventBody::Smtp(_) => RawEventKind::Smtp,
        RawEventBody::Ntlm(_) => RawEventKind::Ntlm,
        RawEventBody::Kerberos(_) => RawEventKind::Kerberos,
        RawEventBody::Ssh(_) => RawEventKind::Ssh,
        RawEventBody::DceRpc(_) => RawEventKind::DceRpc,
        RawEventBody::Ftp(_) => RawEventKind::Ftp,
        RawEventBody::Mqtt(_) => RawEventKind::Mqtt,
        RawEventBody::Ldap(_) => RawEventKind::Ldap,
        RawEventBody::Tls(_) => RawEventKind::Tls,
        RawEventBody::Smb(_) => RawEventKind::Smb,
        RawEventBody::Nfs(_) => RawEventKind::Nfs,
        RawEventBody::Bootp(_) => RawEventKind::Bootp,
        RawEventBody::Dhcp(_) => RawEventKind::Dhcp,
        RawEventBody::Radius(_) => RawEventKind::Radius,
        RawEventBody::Icmp(_) => RawEventKind::Icmp,
        RawEventBody::Netflow5(_) => RawEventKind::Netflow5,
        RawEventBody::Netflow9(_) => RawEventKind::Netflow9,
        RawEventBody::NetworkConnect(_) => RawEventKind::NetworkConnect,
        RawEventBody::ProcessCreate(_) => RawEventKind::ProcessCreate,
        RawEventBody::DriverLoad(_) => RawEventKind::DriverLoad,
        RawEventBody::CreateRemoteThread(_) => RawEventKind::CreateRemoteThread,
        RawEventBody::RawAccessRead(_) => RawEventKind::RawAccessRead,
        RawEventBody::ProcessAccess(_) => RawEventKind::ProcessAccess,
        RawEventBody::RegistryObjectAddDel(_) => RawEventKind::RegistryObjectAddDel,
        RawEventBody::WindowsEventLog(_) => RawEventKind::WindowsEventLog,
        RawEventBody::Journald(_) => RawEventKind::Journald,
        RawEventBody::SysmonServiceStateChange(_) => RawEventKind::SysmonServiceStateChange,
        RawEventBody::SysmonConfigChange(_) => RawEventKind::SysmonConfigChange,
        RawEventBody::SysmonError(_) => RawEventKind::SysmonError,
        RawEventBody::Amsi(_) => RawEventKind::Amsi,
        RawEventBody::Etw(_) => RawEventKind::Etw,
        RawEventBody::Auditd(_) => RawEventKind::Auditd,
        RawEventBody::MacosProcessExec(_) => RawEventKind::MacosProcessExec,
        RawEventBody::MacosProcessExit(_) => RawEventKind::MacosProcessExit,
        RawEventBody::MacosFile(_) => RawEventKind::MacosFile,
        RawEventBody::MacosNetwork(_) => RawEventKind::MacosNetwork,
        RawEventBody::MacosEvent(_) => RawEventKind::MacosEvent,
        other => panic!("no fixture kind for {other:?}"),
    }
}

/// A `NonBrowser` detection about one raw event at `time` from `sensor`.
pub(crate) fn raw_event_event(time: Timestamp, sensor: &str, body: RawEventBody) -> DetectionEvent {
    DetectionEvent {
        time,
        sensor: Some(sensor.to_string()),
        detection_model: DetectionModel::NonBrowser,
        raw_event_kind: kind_of(&body),
        category: Some(EventCategory::CommandAndControl),
        target: Target::RawEvent { time, body },
        score: 0.75,
        detail: Detail::NonBrowser,
        origin: None,
        site: None,
    }
}

/// A conn raw event detection at [`time`] from [`SENSOR`].
pub(crate) fn conn_event(orig: &str, resp: &str) -> DetectionEvent {
    raw_event_event(time(), SENSOR, conn_body(ip(orig), ip(resp)))
}

pub(crate) fn related(addr: &str, role: EndpointRole) -> RelatedIp {
    RelatedIp { ip: ip(addr), role }
}

pub(crate) fn host(addr: &str) -> PrimarySubject {
    PrimarySubject::Host {
        ip: ip(addr),
        role: ThreatRole::Actor,
    }
}

/// An endpoint subject of [`ENDPOINT_ID`] with the addresses `ips` and the
/// default route address `default_route_ip`.
pub(crate) fn endpoint(ips: &[&str], default_route_ip: Option<&str>) -> PrimarySubject {
    PrimarySubject::Endpoint {
        endpoint_id: ENDPOINT_ID,
        ips: ips.iter().map(|addr| ip(addr)).collect(),
        default_route_ip: default_route_ip.map(ip),
        net_state_source: NetStateSource::Observed,
        role: ThreatRole::Actor,
    }
}

/// A detection about an endpoint subject with `ips`, `default_route_ip` and
/// `related_ips`, from [`endpoint_sensor`] at [`time`].
pub(crate) fn endpoint_event(
    ips: &[&str],
    default_route_ip: Option<&str>,
    related_ips: Vec<RelatedIp>,
) -> DetectionEvent {
    let mut event = subject_event(endpoint(ips, default_route_ip), related_ips);
    event.sensor = Some(endpoint_sensor());
    event
}

/// A detection at `time`, in nanoseconds since the UNIX epoch, that the endpoint
/// [`ENDPOINT_ID`] newly opened the port of `key`, the fields of the row's key.
pub(crate) fn opened_port(time: i64, key: Vec<(&str, HostStateValue)>) -> DetectionEvent {
    let mut event = endpoint_event(&["10.0.0.1"], None, Vec::new());
    event.time = Timestamp::from_nanosecond(i128::from(time)).expect("in range");
    event.detection_model = DetectionModel::HostStateChange;
    event.raw_event_kind = RawEventKind::HostState;
    event.detail = Detail::HostStateChange(HostStateChangeDetail {
        table: "listening_port".to_string(),
        change: HostStateChange::Added,
        key: key
            .into_iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect(),
        before: None,
        after: Vec::new(),
        baseline_snapshot: 1,
        baseline_time: time,
        snapshot: 2,
        truncated: 0,
    });
    event
}

/// The key of a listening port.
pub(crate) fn port_key(
    protocol: &str,
    address: &str,
    port: i64,
) -> Vec<(&'static str, HostStateValue)> {
    vec![
        ("protocol", HostStateValue::Text(protocol.to_string())),
        ("address", HostStateValue::Text(address.to_string())),
        ("port", HostStateValue::Int(port)),
    ]
}

/// A `PortScan` detection about `primary`, from [`SENSOR`] at [`time`].
pub(crate) fn subject_event(
    primary: PrimarySubject,
    related_ips: Vec<RelatedIp>,
) -> DetectionEvent {
    let time = time();
    DetectionEvent {
        time,
        sensor: Some(SENSOR.to_string()),
        detection_model: DetectionModel::PortScan,
        raw_event_kind: RawEventKind::Conn,
        category: Some(EventCategory::Reconnaissance),
        target: Target::Subject {
            primary,
            related_ips,
            window: TimeWindow {
                start: time
                    .checked_sub(jiff::SignedDuration::from_secs(60))
                    .expect("in range"),
                end: time,
            },
        },
        score: 3.0,
        detail: Detail::PortScan(PortScanDetail {
            resp_ports: vec![22, 80],
            proto: 6,
        }),
        origin: None,
        site: None,
    }
}

/// A device history whose addresses are in no other part of
/// [`device_history_events`]. The bytes of its count all differ, and the count
/// fits no `i64`.
pub(crate) fn device_history() -> DeviceHistory {
    DeviceHistory {
        other_ips: vec![ip("198.51.100.7"), ip("2001:db8::7")],
        other_ip_count: 0xf1f2_f3f4_f5f6_f7f8,
        shared_adapter: true,
    }
}

/// Replaces the device history of `event`, whose detail must have one.
pub(crate) fn set_device_history(event: &mut DetectionEvent, history: Option<DeviceHistory>) {
    match &mut event.detail {
        Detail::WindowClusterShift(detail) => detail.device_history = history,
        Detail::TimeOfWeekDeviation(detail) => detail.device_history = history,
        Detail::TimeSeriesFirstSeen(detail) => detail.device_history = history,
        other => panic!("no device history in {other:?}"),
    }
}

/// A full rule likeness, whose fields all have a value of their own: a
/// candidate of two rules, with an author and with none, whose highest severity
/// no listed rule has, and one of a single rule without optional values.
pub(crate) fn compared() -> RuleLikeness {
    let first = RuleMember {
        source: SignatureSource::SigmaHq,
        rule_id: "rule-1".to_string(),
        title: "Synthetic rule 1".to_string(),
        author: Some("Synthetic Author".to_string()),
        classification: Some("synthetic".to_string()),
        techniques: vec!["T1059".to_string(), "T1105".to_string()],
        severity: Some("medium".to_string()),
        similarity: 0.75,
        evidence: 12.5,
        matched_source_samples: 21,
        matched_record_samples: 22,
        missing_words: 23,
        other_words: 24,
        conditions_unread: true,
        exclusion_unread: false,
    };
    let second = RuleMember {
        source: SignatureSource::EtOpen,
        rule_id: "2000001".to_string(),
        title: "Synthetic rule 2".to_string(),
        author: None,
        severity: Some("low".to_string()),
        similarity: 0.5,
        evidence: 6.25,
        exclusion_unread: true,
        ..first.clone()
    };
    let third = RuleMember {
        rule_id: "rule-3".to_string(),
        title: "Synthetic rule 3".to_string(),
        classification: None,
        techniques: Vec::new(),
        severity: None,
        conditions_unread: false,
        ..second.clone()
    };
    RuleLikeness::Compared {
        rules_digest: std::array::from_fn(|i| u8::try_from(i + 1).expect("at most 32")),
        measured_at: 1_766_218_150_123_456_789,
        rules: 11,
        rules_skipped: 12,
        source_samples: 13,
        record_samples: 14,
        total: 15,
        value_truncated: true,
        rules_unchecked: 16,
        site_words_known: false,
        candidates: vec![
            RuleCandidate {
                matched_words: vec!["powershell".to_string(), "downloadstring".to_string()],
                matched_total: 17,
                members: vec![first, second],
                members_total: 18,
                members_max_severity: Some("critical".to_string()),
            },
            RuleCandidate {
                matched_words: vec!["certutil".to_string()],
                matched_total: 1,
                members: vec![third],
                members_total: 1,
                members_max_severity: None,
            },
        ],
    }
}

/// A rule likeness that found no similar rule, with the flags of [`compared`]
/// the other way round.
pub(crate) fn compared_without_candidates() -> RuleLikeness {
    RuleLikeness::Compared {
        rules_digest: [7; 32],
        measured_at: 1,
        rules: 2,
        rules_skipped: 0,
        source_samples: 1,
        record_samples: 1,
        total: 0,
        value_truncated: false,
        rules_unchecked: 0,
        site_words_known: true,
        candidates: Vec::new(),
    }
}

/// Returns the rule likeness of `event`, whose detail must have one.
pub(crate) fn rule_likeness_mut(event: &mut DetectionEvent) -> &mut Option<RuleLikeness> {
    match &mut event.detail {
        Detail::FarOutlier(FarOutlierDetail::Prefix { rule_likeness, .. }) => rule_likeness,
        Detail::RepeatedOutlier(detail) => &mut detail.rule_likeness,
        Detail::ClusterNovelty(detail) => &mut detail.rule_likeness,
        Detail::ClusterInflowSurge(detail) => &mut detail.rule_likeness,
        other => panic!("no rule likeness in {other:?}"),
    }
}

/// A detection of each model whose detail has a rule likeness, with `likeness`
/// as that and every other field of the detail filled with a value of its own.
pub(crate) fn rule_likeness_events(likeness: Option<&RuleLikeness>) -> [DetectionEvent; 4] {
    let sources = || vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()];
    let representatives = || {
        vec![RepresentativeEvent {
            sensor: SENSOR.to_string(),
            time: 1_766_218_140_000_000_001,
        }]
    };
    let shape = || ClusterShape::Prefix {
        signature: "example.com /index".to_string(),
    };
    let raw_event = |model, detail| {
        let mut event = raw_event_event(
            time(),
            SENSOR,
            http_body(ip("10.0.0.1"), ip("198.51.100.7")),
        );
        event.detection_model = model;
        event.detail = detail;
        event
    };
    let cluster = |model, detail| {
        let mut event = subject_event(
            PrimarySubject::Cluster {
                clustering_model: 12,
                cluster_id: 34,
            },
            vec![related("10.0.0.1", EndpointRole::Source)],
        );
        event.detection_model = model;
        event.raw_event_kind = RawEventKind::Http;
        event.detail = detail;
        event
    };
    let mut events = [
        raw_event(
            DetectionModel::FarOutlier,
            Detail::FarOutlier(FarOutlierDetail::Prefix {
                nearest_cluster_id: Some(1),
                nearest_signature: Some("example.com /".to_string()),
                matched_tokens: 2,
                prefix_len: 3,
                diverged_token: Some("cmd.php".to_string()),
                pattern_count: 4,
                truncated_in_pattern: 5,
                rule_likeness: None,
            }),
        ),
        raw_event(
            DetectionModel::RepeatedOutlier,
            Detail::RepeatedOutlier(RepeatedOutlierDetail {
                pattern: "example.com cmd.php".to_string(),
                first_seen: 1_766_218_140_000_000_002,
                rounds: 6,
                cumulative: 7,
                this_round: 8,
                sources: 9,
                top_sources: sources(),
                truncated_in_pattern: 10,
                rule_likeness: None,
            }),
        ),
        cluster(
            DetectionModel::ClusterNovelty,
            Detail::ClusterNovelty(ClusterNoveltyDetail {
                created_at: 1_766_218_140_000_000_003,
                age_seconds: 11,
                first_seen: Some(1_766_218_140_000_000_004),
                outlier_rounds: Some(12),
                cumulative: 13,
                this_round: 14,
                sources: 15,
                top_sources: sources(),
                truncated_related_ips: 16,
                shape: shape(),
                representatives: representatives(),
                rule_likeness: None,
            }),
        ),
        cluster(
            DetectionModel::ClusterInflowSurge,
            Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                inflow: 17,
                carried_inflow: 18,
                expected: 1.25,
                ratio: 13.5,
                top_sources: vec![("10.0.0.1".to_string(), 19)],
                truncated_related_ips: 20,
                shape: shape(),
                representatives: representatives(),
                rule_likeness: None,
            }),
        ),
    ];
    for event in &mut events {
        *rule_likeness_mut(event) = likeness.cloned();
    }
    events
}

/// A detection about the host 192.0.2.9 of each model whose detail has a
/// device history, with `history` as that and every other field of the detail
/// filled with a value of its own.
pub(crate) fn device_history_events(history: Option<&DeviceHistory>) -> [DetectionEvent; 3] {
    let time_series_id = "7/192.0.2.9".to_string();
    let seconds_later = |seconds| {
        time()
            .checked_add(jiff::SignedDuration::from_secs(seconds))
            .expect("in range")
    };
    let shift = WindowClusterShiftDetail {
        time_series_id: time_series_id.clone(),
        window_start: seconds_later(1),
        usual_cluster_id: 2,
        usual_windows: 10,
        history_windows: 14,
        current_cluster_id: Some(5),
        distance: 2.5,
        top_slots: vec![SlotDeviation {
            slot_start: seconds_later(2),
            value: 6.5,
            centroid_value: 1.5,
        }],
        truncated: 3,
        pcap_truncated: Some(250),
        device_history: None,
    };
    let deviation = TimeOfWeekDeviationDetail {
        time_series_id: time_series_id.clone(),
        window_start: seconds_later(1),
        basis: DeviationBasis::DayTotal,
        history: DeviationHistory::WeekdayOrWeekend,
        history_windows: 4,
        value: 40.5,
        usual_max: 2.5,
        usual_mean: 1.5,
        usual_std_dev: 0.5,
        slots: vec![DeviatingSlot {
            slot_start: seconds_later(2),
            value: 30.5,
            usual_max: 3.5,
            score: 12.5,
        }],
        slot_count: 5,
        day_total: Some(DayTotal {
            value: 900.5,
            usual_max: 400.5,
            usual_mean: 300.5,
            score: Some(6.5),
        }),
        co_deviating_hosts: 7,
        truncated: 3,
        pcap_truncated: Some(250),
        device_history: None,
        range_changed: None,
    };
    let first_seen = TimeSeriesFirstSeenDetail {
        time_series_id,
        window_start: seconds_later(1),
        last_seen: Some(seconds_later(-20 * 86_400)),
        idle_days: 19,
        first_slot: seconds_later(2),
        active_slots: 4,
        value: 12.5,
        new_hosts: 2,
        truncated: 3,
        pcap_truncated: Some(250),
        device_history: None,
    };
    [
        Detail::WindowClusterShift(shift),
        Detail::TimeOfWeekDeviation(deviation),
        Detail::TimeSeriesFirstSeen(first_seen),
    ]
    .map(|detail| {
        let mut event = subject_event(
            host("192.0.2.9"),
            vec![related("203.0.113.1", EndpointRole::Destination)],
        );
        event.detection_model = detail.detection_model();
        event.detail = detail;
        set_device_history(&mut event, history.cloned());
        event
    })
}

/// Returns a `TimeOfWeekDeviation` event about a host, judged by device, with
/// `range_changed` in its detail. No field of the detail but that one is empty
/// or zero, and no two are equal.
pub(crate) fn host_time_of_week_event(range_changed: Option<Timestamp>) -> DetectionEvent {
    time_of_week_event(
        PrimarySubject::Host {
            ip: ip("192.0.2.9"),
            role: ThreatRole::Actor,
        },
        vec![related("198.51.100.7", EndpointRole::Destination)],
        host_time_of_week_detail(range_changed),
    )
}

/// Returns a `TimeOfWeekDeviation` event about a customer network, as an engine
/// sends it, with `range_changed` in its detail.
pub(crate) fn network_time_of_week_event(range_changed: Option<Timestamp>) -> DetectionEvent {
    let name = "본사 1층/A";
    time_of_week_event(
        PrimarySubject::Network {
            customer: STAMP_CUSTOMER,
            name: name.to_string(),
            role: ThreatRole::Actor,
        },
        Vec::new(),
        TimeOfWeekDeviationDetail {
            time_series_id: format!("7/{}", encode_network_series(name)),
            basis: DeviationBasis::DayTotal,
            history: DeviationHistory::WeekdayOrWeekend,
            pcap_truncated: None,
            device_history: None,
            ..host_time_of_week_detail(range_changed)
        },
    )
}

/// Returns a `TimeOfWeekDeviation` event about `primary` with `detail`.
fn time_of_week_event(
    primary: PrimarySubject,
    related_ips: Vec<RelatedIp>,
    detail: TimeOfWeekDeviationDetail,
) -> DetectionEvent {
    DetectionEvent {
        sensor: None,
        detection_model: DetectionModel::TimeOfWeekDeviation,
        category: Some(EventCategory::Exfiltration),
        detail: Detail::TimeOfWeekDeviation(detail),
        ..subject_event(primary, related_ips)
    }
}

/// Returns the detail of [`host_time_of_week_event`].
fn host_time_of_week_detail(range_changed: Option<Timestamp>) -> TimeOfWeekDeviationDetail {
    let at = |seconds| {
        time()
            .checked_add(jiff::SignedDuration::from_secs(seconds))
            .expect("in range")
    };
    TimeOfWeekDeviationDetail {
        time_series_id: "7/192.0.2.9".to_string(),
        window_start: at(-86_400),
        basis: DeviationBasis::Slot,
        history: DeviationHistory::SameWeekday,
        history_windows: 5,
        value: 101.5,
        usual_max: 102.5,
        usual_mean: 103.5,
        usual_std_dev: 104.5,
        slots: vec![DeviatingSlot {
            slot_start: at(-3_600),
            value: 105.5,
            usual_max: 106.5,
            score: 107.5,
        }],
        slot_count: 108,
        day_total: Some(DayTotal {
            value: 109.5,
            usual_max: 110.5,
            usual_mean: 111.5,
            score: Some(112.5),
        }),
        co_deviating_hosts: 113,
        truncated: 114,
        pcap_truncated: Some(115),
        device_history: Some(DeviceHistory {
            other_ips: vec![ip("192.0.2.10"), ip("2001:db8::10")],
            other_ip_count: 116,
            shared_adapter: true,
        }),
        range_changed,
    }
}

/// The time the ranges of the network changed in the events above, some days
/// before their window: 2025-12-20T08:09:10.123456789Z.
pub(crate) fn range_changed() -> Timestamp {
    at(1_766_218_150_123_456_789)
}

/// Returns `event` as a stored record with unresolved country codes.
pub(crate) fn stored(event: DetectionEvent) -> StoredDetectionEvent {
    let country_codes = record::country_codes(&event, None);
    StoredDetectionEvent {
        event,
        stamp: stamp(),
        country_codes,
    }
}

/// Returns `event` as a stored record with the codes `lookup` gives.
pub(crate) fn stored_with(
    event: DetectionEvent,
    codes: &[(&str, [u8; 2])],
) -> StoredDetectionEvent {
    let lookup = FakeCountryLookup {
        codes: codes.iter().map(|(addr, code)| (ip(addr), *code)).collect(),
    };
    let country_codes = record::country_codes(&event, Some(&lookup));
    StoredDetectionEvent {
        event,
        stamp: stamp(),
        country_codes,
    }
}
