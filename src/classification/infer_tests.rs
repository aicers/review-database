//! Tests of matching the inputs of a device and of choosing its values.

use std::net::{IpAddr, Ipv4Addr};

use review_protocol::types::{DaiDhcpClientMsg, DaiObservationBody, DaiSide, DaiSoftwareSource};

use super::{infer::DeviceInputs, tests::test_pack, *};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const NOW: i64 = 5;
const LOW: DaiConfidence = DaiConfidence::Low;
const MEDIUM: DaiConfidence = DaiConfidence::Medium;
const HIGH: DaiConfidence = DaiConfidence::High;

/// Returns the classification `add` gives a device with `pack` applied.
fn classify(
    pack: &ClassificationPack,
    add: impl FnOnce(&mut DeviceInputs<'_>),
) -> DaiDeviceClassification {
    classify_set(pack, &DaiOperatorClassification::default(), add)
}

/// Returns the classification `add` gives a device with `pack` applied on
/// which an operator set `set`.
fn classify_set(
    pack: &ClassificationPack,
    set: &DaiOperatorClassification,
    add: impl FnOnce(&mut DeviceInputs<'_>),
) -> DaiDeviceClassification {
    pack.check().unwrap();
    let matcher = Matcher::new(Arc::new(
        ClassificationTables::compile(pack.clone()).unwrap(),
    ));
    let mut inputs = matcher.inputs();
    add(&mut inputs);
    inputs.classify(set, None, NOW)
}

/// Returns the value and grade of each field that has a value, the conflicts
/// as `?`, in the order type, family, name, version, vendor; the grade of a
/// value an operator set is `set`.
fn summary(classification: &DaiDeviceClassification) -> String {
    fn field<T: fmt::Display>(field: &DaiInferredField<T>) -> String {
        assert!(!field.in_conflict() || (field.inferred.is_none() && field.evidence.is_empty()));
        match &field.inferred {
            Some(inferred) => {
                let (origin, grade) = match inferred.grade {
                    Some(grade) => (DaiInferenceOrigin::Pack, grade.to_string()),
                    None => (DaiInferenceOrigin::DeviceOperator, "set".to_owned()),
                };
                assert_eq!(inferred.origin, origin);
                assert_eq!(field.evidence.is_empty(), inferred.grade.is_none());
                format!("{}:{grade}", inferred.value)
            }
            None if field.in_conflict() => "?".to_owned(),
            None => "-".to_owned(),
        }
    }
    [
        field(&classification.device_type),
        field(&classification.os_family),
        field(&classification.os_name),
        field(&classification.os_version),
        field(&classification.vendor),
    ]
    .join(" ")
}

const EMPTY: &str = "- - - - -";

/// Returns the (input, rule, observed) of each evidence entry.
fn evidence<T>(field: &DaiInferredField<T>) -> Vec<(DaiInputKind, &str, &str)> {
    field.evidence.iter().map(entry).collect()
}

fn entry(evidence: &DaiInferenceEvidence) -> (DaiInputKind, &str, &str) {
    (
        evidence.input,
        evidence.rule_id.as_deref().unwrap(),
        &evidence.observed,
    )
}

/// A DHCP fingerprint's matched fields.
#[derive(Clone)]
struct Dhcp {
    options: Vec<u8>,
    class_id: Vec<u8>,
    client_id_type: Option<u8>,
    client_arch: Vec<u16>,
    ip_ttl: Option<u8>,
}

impl Dhcp {
    fn new(options: &[u8]) -> Self {
        Self {
            options: options.to_vec(),
            class_id: Vec::new(),
            client_id_type: None,
            client_arch: Vec::new(),
            ip_ttl: None,
        }
    }

    fn body(&self) -> DaiObservationBody {
        DaiObservationBody::DhcpFingerprint {
            mac: [0; 6],
            msg: DaiDhcpClientMsg::Discover,
            param_req_list: self.options.clone(),
            class_id: self.class_id.clone(),
            client_id_type: self.client_id_type,
            client_arch: self.client_arch.clone(),
            lease_secs: None,
            htype: 1,
            hops: 0,
            flags: 0,
            sname: String::new(),
            file: String::new(),
            ip_ttl: self.ip_ttl,
            renewing: false,
        }
    }
}

fn mdns(services: &[&str], txt: &[&str]) -> DaiObservationBody {
    let texts = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
    DaiObservationBody::MdnsAdvert {
        ip: IP,
        host: String::new(),
        services: texts(services),
        txt: texts(txt),
    }
}

fn ssdp(server: &str) -> DaiObservationBody {
    DaiObservationBody::SsdpAdvert {
        ip: IP,
        kind: String::new(),
        usn: String::new(),
        server: server.to_owned(),
    }
}

/// Returns the SYN fingerprint `syn-1` of the test pack matches, with the
/// TTL `ip_ttl`.
fn syn(ip_ttl: u8) -> DaiObservationBody {
    DaiObservationBody::SynFingerprint {
        ip: IP,
        mac: None,
        ip_ttl,
        df: true,
        tcp_flags: 2,
        window: 64240,
        window_scale: Some(7),
        mss: Some(1460),
        options: vec![2, 4, 8, 1, 3],
    }
}

fn result(json: &str) -> PackResult {
    serde_json::from_str(json).unwrap()
}

/// Returns an `ssdp.jsonl` rule yielding a vendor for the texts `pattern`
/// matches.
fn ssdp_vendor(id: &str, pattern: &str, vendor: &str, grade: DaiConfidence) -> PackPatternRule {
    PackPatternRule {
        id: id.to_owned(),
        pattern: pattern.to_owned(),
        result: PackResult {
            vendor: Some(vendor.to_owned()),
            ..PackResult::default()
        },
        grade,
    }
}

fn define_vendor(pack: &mut ClassificationPack, vendor: &str) {
    pack.normalize.push(PackNormalizeRow {
        kind: PackNormalizeKind::Vendor,
        value: vendor.to_owned(),
        family: None,
        os_name: None,
        display: None,
    });
}

// ---- Matching ----

#[test]
fn the_longest_oui_prefix_wins_and_local_macs_match_nothing() {
    let pack = test_pack();
    let vendor = |mac: &str| {
        let classification = classify(&pack, |inputs| inputs.add_mac(mac));
        let vendor = classification.vendor;
        assert_eq!(
            vendor.evidence.len(),
            usize::from(vendor.inferred.is_some())
        );
        vendor.evidence.first().map(|evidence| {
            let (input, rule, observed) = entry(evidence);
            assert_eq!((input, observed), (DaiInputKind::Oui, mac));
            let inferred = vendor.inferred.clone().unwrap();
            (inferred.value, inferred.grade.unwrap(), rule.to_owned())
        })
    };
    let expected = |name: &str, grade, rule: &str| Some((name.to_owned(), grade, rule.to_owned()));
    assert_eq!(vendor("00:00:5e:00:00:01"), expected("Acme", LOW, "oui-1"));
    assert_eq!(
        vendor("00:00:5e:1f:00:01"),
        expected("Globex", LOW, "oui-2")
    );
    assert_eq!(
        vendor("00:00:5e:1a:bf:ff"),
        expected("Globex", MEDIUM, "oui-3")
    );
    assert_eq!(vendor("00:00:5f:00:00:01"), None);

    let mut local = test_pack();
    local.oui[0].prefix = "02005e".to_owned();
    let classification = classify(&local, |inputs| inputs.add_mac("02:00:5e:00:00:01"));
    assert_eq!(summary(&classification), EMPTY);
}

#[test]
fn dhcp_rules_need_the_whole_list_in_order_and_every_condition() {
    let pack = test_pack();
    let dhcp = |fingerprint: &Dhcp| {
        let classification = classify(&pack, |inputs| inputs.add_body(&fingerprint.body()));
        summary(&classification)
    };
    assert_eq!(dhcp(&Dhcp::new(&[1, 3])), "- linux:low - - -");
    for other in [&[3, 1][..], &[1], &[1, 3, 6], &[]] {
        assert_eq!(dhcp(&Dhcp::new(other)), EMPTY, "{other:?}");
    }

    let full = Dhcp {
        class_id: b"MSFT 5.0".to_vec(),
        client_id_type: Some(1),
        client_arch: vec![0, 7],
        ip_ttl: Some(127),
        ..Dhcp::new(&[1, 3, 6, 15, 31, 33])
    };
    let matched = "workstation:high windows:high - - -";
    assert_eq!(dhcp(&full), matched);
    let changes: [fn(&mut Dhcp); 11] = [
        |d| d.class_id = b"MSFT 5.07".to_vec(),
        |d| d.class_id.clear(),
        |d| d.client_id_type = Some(255),
        |d| d.client_id_type = None,
        |d| d.client_arch = vec![7, 0],
        |d| d.client_arch = vec![0],
        |d| d.client_arch.clear(),
        |d| d.ip_ttl = Some(64),
        |d| d.ip_ttl = Some(129),
        |d| d.ip_ttl = None,
        |d| d.options.reverse(),
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut fingerprint = full.clone();
        change(&mut fingerprint);
        assert_eq!(dhcp(&fingerprint), EMPTY, "{index}");
    }

    // Without the conditions, the rule takes a fingerprint lacking them.
    let mut open = test_pack();
    let rule = &mut open.dhcp[0];
    (rule.class_id, rule.client_id_type) = (None, None);
    (rule.client_arch, rule.ip_ttl) = (None, None);
    let bare = Dhcp::new(&full.options).body();
    let classification = classify(&open, |inputs| inputs.add_body(&bare));
    assert_eq!(summary(&classification), matched);
    assert_eq!(
        evidence(&classification.os_family),
        [(DaiInputKind::Dhcp, "dhcp-1", "1,3,6,15,31,33")]
    );
    // An absent value is no match even for a condition that is empty too.
    open.dhcp[0].client_arch = Some(Vec::new());
    open.dhcp[1].class_id = Some(".*".to_owned());
    let classification = classify(&open, |inputs| {
        inputs.add_body(&bare);
        inputs.add_body(&Dhcp::new(&[1, 3]).body());
    });
    assert_eq!(summary(&classification), EMPTY);
}

#[test]
fn option_60_is_matched_as_text_or_as_hexadecimal() {
    let mut pack = test_pack();
    let mut rule = pack.dhcp_vendor_class[0].clone();
    rule.id = "vendor-class-2".to_owned();
    rule.pattern = "^ff0a$".to_owned();
    rule.result = result(r#"{"device_type":"voip"}"#);
    pack.dhcp_vendor_class.push(rule.clone());
    rule.id = "vendor-class-3".to_owned();
    rule.pattern = String::new();
    rule.result = result(r#"{"vendor":"Globex"}"#);
    pack.dhcp_vendor_class.push(rule);
    let class = |class_id: &[u8]| {
        let fingerprint = Dhcp {
            class_id: class_id.to_vec(),
            ..Dhcp::new(&[])
        };
        classify(&pack, |inputs| inputs.add_body(&fingerprint.body()))
    };

    let text = class(b"android-dhcp-14");
    assert_eq!(
        summary(&text),
        "mobile:high android:high Android:high 14:high Globex:high"
    );
    assert_eq!(
        evidence(&text.os_version),
        [(
            DaiInputKind::DhcpVendorClass,
            "vendor-class-1",
            "android-dhcp-14"
        )]
    );
    let hex = class(&[0xff, 0x0a]);
    assert_eq!(summary(&hex), "voip:high - - - Globex:high");
    assert_eq!(evidence(&hex.device_type)[0].2, "ff0a");
    // The bytes `ff0a` as text match as well; an absent option does not,
    // even a regex that matches the empty text.
    assert_eq!(summary(&class(b"ff0a")), "voip:high - - - Globex:high");
    assert_eq!(summary(&class(b"")), EMPTY);
}

#[test]
fn syn_rules_compare_the_raised_ttl_and_the_optional_columns_they_have() {
    let pack = test_pack();
    let of = |body: &DaiObservationBody| classify(&pack, |inputs| inputs.add_body(body));
    for (ttl, matches) in [
        (0, true),
        (63, true),
        (64, true),
        (65, false),
        (128, false),
        (129, false),
        (255, false),
    ] {
        let expected = if matches { "- linux:low - - -" } else { EMPTY };
        assert_eq!(summary(&of(&syn(ttl))), expected, "{ttl}");
    }
    assert_eq!(
        evidence(&of(&syn(57)).os_family),
        [(
            DaiInputKind::Syn,
            "syn-1",
            "ttl=57 df=true window=64240 window_scale=7 mss=1460 options=2,4,8,1,3"
        )]
    );

    let changed = |change: fn(&mut DaiObservationBody)| {
        let mut body = syn(64);
        change(&mut body);
        summary(&of(&body))
    };
    for change in [
        (|body| {
            if let DaiObservationBody::SynFingerprint { df, .. } = body {
                *df = false;
            }
        }) as fn(&mut DaiObservationBody),
        |body| {
            if let DaiObservationBody::SynFingerprint { window, .. } = body {
                *window = 1;
            }
        },
        |body| {
            if let DaiObservationBody::SynFingerprint { window_scale, .. } = body {
                *window_scale = None;
            }
        },
        |body| {
            if let DaiObservationBody::SynFingerprint { mss, .. } = body {
                *mss = Some(1400);
            }
        },
        |body| {
            if let DaiObservationBody::SynFingerprint { options, .. } = body {
                options.swap(0, 1);
            }
        },
    ] {
        assert_eq!(changed(change), EMPTY);
    }

    // A rule without a window scale and an MSS takes any; 129 is raised to
    // 255.
    for (window_scale, mss) in [(None, None), (Some(3), Some(536))] {
        let body = DaiObservationBody::SynFingerprint {
            ip: IP,
            mac: None,
            ip_ttl: 129,
            df: false,
            tcp_flags: 2,
            window: 4128,
            window_scale,
            mss,
            options: vec![2],
        };
        assert_eq!(summary(&of(&body)), "network:low - - - -");
    }
}

#[test]
fn mdns_rules_match_a_service_a_txt_value_or_both() {
    let pack = test_pack();
    let of = |pack: &ClassificationPack, services: &[&str], txt: &[&str]| {
        classify(pack, |inputs| inputs.add_body(&mdns(services, txt)))
    };
    let printer = of(&pack, &["_http._tcp", "_ipp._tcp"], &[]);
    assert_eq!(summary(&printer), "printer:medium - - - -");
    assert_eq!(
        evidence(&printer.device_type),
        [(DaiInputKind::Mdns, "mdns-1", "_ipp._tcp")]
    );
    assert_eq!(summary(&of(&pack, &["_ipp._tcp.local"], &[])), EMPTY);

    // The TXT rule holds whatever the services are.
    for services in [&[][..], &["_x._tcp"], &["_y._udp", "_z._tcp"]] {
        let camera = of(&pack, services, &["id=1", "model=Acme Cam=3"]);
        assert_eq!(summary(&camera), "iot:medium - - - Acme:medium");
        assert_eq!(evidence(&camera.vendor)[0].2, "model=Acme Cam=3");
    }
    for txt in ["name=Acme Cam", "model=An Acme Cam", "model=", "model"] {
        assert_eq!(summary(&of(&pack, &[], &[txt])), EMPTY, "{txt}");
    }

    let mut both = test_pack();
    both.mdns[1].service = Some("_cam._tcp".to_owned());
    both.mdns[1].pattern = Some(".*".to_owned());
    assert_eq!(summary(&of(&both, &["_cam._tcp"], &["model="])), EMPTY);
    assert_eq!(summary(&of(&both, &["_cam._tcp"], &[])), EMPTY);
    assert_eq!(summary(&of(&both, &["_x._tcp"], &["model=a"])), EMPTY);
    let camera = of(&both, &["_cam._tcp"], &["model=a"]);
    assert_eq!(summary(&camera), "iot:medium - - - Acme:medium");
    assert_eq!(evidence(&camera.vendor)[0].2, "_cam._tcp model=a");
}

#[test]
fn ssh_banners_are_matched_without_their_prefix_on_both_sides() {
    let pack = test_pack();
    let of = |side, text: &str| {
        classify(&pack, |inputs| {
            inputs.add_software(side, DaiSoftwareSource::Ssh, text);
        })
    };
    let banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3";
    for side in [DaiSide::Client, DaiSide::Server] {
        let ubuntu = of(side, banner);
        assert_eq!(summary(&ubuntu), "- linux:high Ubuntu:high - -");
        assert_eq!(
            evidence(&ubuntu.os_name),
            [(DaiInputKind::SshBanner, "ssh-1", banner)]
        );
    }
    let server = DaiSide::Server;
    assert_eq!(
        summary(&of(server, "SSH-1.99-AcmeSwitch-7")),
        "network:medium - - - Acme:medium"
    );
    // A rule with only a product yields nothing; nor does an empty text.
    assert_eq!(summary(&of(server, "SSH-2.0-dropbear_2022.83")), EMPTY);
    assert_eq!(summary(&of(server, "SSH-2.0-SSH-2.0-AcmeSwitch")), EMPTY);
    let mut any = test_pack();
    any.ssh[2].pattern = String::new();
    for (text, matches) in [("SSH-2.0-", false), ("", false), ("SSH-2.0-x", true)] {
        let classification = classify(&any, |inputs| {
            inputs.add_software(server, DaiSoftwareSource::Ssh, text);
        });
        assert_eq!(summary(&classification) != EMPTY, matches, "{text}");
    }
}

#[test]
fn client_user_agents_match_by_family_at_medium_at_most() {
    let mut pack = test_pack();
    for rule in &mut pack.ua_map {
        rule.grade = HIGH;
    }
    let of = |side, source, text: &str| {
        classify(&pack, |inputs| inputs.add_software(side, source, text))
    };
    let agent = "Mozilla/5.0 (Windows NT 10.0; acmephone build) Firefox/140.0";
    let http = DaiSoftwareSource::HttpUserAgent;
    let matched = of(DaiSide::Client, http, agent);
    assert_eq!(
        summary(&matched),
        // The device family `$1` is the text as it was sent.
        "- windows:medium Windows:medium - -"
    );
    let phone = of(DaiSide::Client, http, "x (Linux; AcmePhone Build)");
    assert_eq!(summary(&phone), "mobile:medium - - - Acme:medium");
    assert_eq!(
        evidence(&phone.vendor),
        [(
            DaiInputKind::UserAgent,
            "ua-2",
            "x (Linux; AcmePhone Build)"
        )]
    );
    assert_eq!(summary(&of(DaiSide::Server, http, agent)), EMPTY);
    assert_eq!(
        summary(&of(
            DaiSide::Client,
            DaiSoftwareSource::TlsCertSubject,
            agent
        )),
        EMPTY
    );

    // The cap comes before the raise.
    let raised = classify(&pack, |inputs| {
        inputs.add_software(DaiSide::Client, http, "x (Linux; AcmePhone Build)");
        inputs.add_mac("00:00:5e:00:00:01");
    });
    assert_eq!(summary(&raised), "mobile:medium - - - Acme:high");
}

/// Returns the test pack with `rows` as its `ua_map.jsonl` and with OS
/// parsers as those of uap-core, which give every Windows one family and
/// tell its versions apart by major and minor.
fn os_version_pack(rows: serde_json::Value) -> ClassificationPack {
    let mut pack = test_pack();
    let windows = |regex: &str, major: &str, minor: &str| {
        serde_json::json!({
            "regex": regex,
            "os_replacement": "Windows",
            "os_v1_replacement": major,
            "os_v2_replacement": minor,
        })
    };
    pack.ua_regexes["os_parsers"] = serde_json::json!([
        windows(r"Windows NT 6\.1", "7", ""),
        windows(r"Windows NT 6\.2", "8", ""),
        windows(r"Windows NT 6\.3", "8", "1"),
        windows(r"Windows NT 6\.8", "8", "10"),
        windows("Windows CE", "", ""),
        { "regex": r"(Ubuntu)(?:/(\d+)(?:\.(\d+))?)?" },
    ]);
    pack.ua_map = serde_json::from_value(rows).unwrap();
    pack
}

/// Returns the classification of a device whose client sent `agent`.
fn classify_agent(pack: &ClassificationPack, agent: &str) -> DaiDeviceClassification {
    classify(pack, |inputs| {
        inputs.add_software(DaiSide::Client, DaiSoftwareSource::HttpUserAgent, agent);
    })
}

#[test]
fn ua_map_rows_compare_the_os_version_columns_they_have() {
    let rows = [
        // The columns of a row and the user agents it matches.
        (serde_json::json!({}), [true, true, true, true, true]),
        (
            serde_json::json!({"os_major": "8"}),
            [false, true, true, true, false],
        ),
        (
            serde_json::json!({"os_major": "8", "os_minor": ""}),
            [false, true, false, false, false],
        ),
        (
            serde_json::json!({"os_major": "8", "os_minor": "1"}),
            [false, false, true, false, false],
        ),
        (
            serde_json::json!({"os_major": "7", "os_minor": "1"}),
            [false; 5],
        ),
        (serde_json::json!({"os_major": "08"}), [false; 5]),
    ];
    // Windows 7, 8, 8.1, "8.10" and one without a version.
    let agents = [
        "Mozilla/5.0 (Windows NT 6.1)",
        "Mozilla/5.0 (Windows NT 6.2)",
        "Mozilla/5.0 (Windows NT 6.3)",
        "Mozilla/5.0 (Windows NT 6.8)",
        "Mozilla/5.0 (Windows CE)",
    ];
    for (columns, matches) in rows {
        let mut row = serde_json::json!({
            "id": "ua-v",
            "field": "os",
            "family": "Windows",
            "result": {"os_name": "Windows 8"},
            "grade": "medium",
        });
        row.as_object_mut()
            .unwrap()
            .extend(columns.as_object().unwrap().clone());
        let pack = os_version_pack(serde_json::json!([row]));
        for (agent, matches) in agents.into_iter().zip(matches) {
            assert_eq!(
                summary(&classify_agent(&pack, agent)) != EMPTY,
                matches,
                "{columns} {agent}"
            );
        }
        // The version of another family is not that of this one.
        assert_eq!(summary(&classify_agent(&pack, "x (Ubuntu/8.1)")), EMPTY);
    }
}

#[test]
fn a_family_row_and_a_version_row_both_contribute() {
    let pack = os_version_pack(serde_json::json!([
        {
            "id": "ua-family", "field": "os", "family": "Windows",
            "result": {"os_family": "windows"}, "grade": "medium",
        },
        {
            "id": "ua-8", "field": "os", "family": "Windows",
            "os_major": "8", "os_minor": "",
            "result": {"os_name": "Windows 8"}, "grade": "medium",
        },
        {
            "id": "ua-8.1", "field": "os", "family": "Windows",
            "os_major": "8", "os_minor": "1",
            "result": {"os_name": "Windows 8.1"}, "grade": "medium",
        },
    ]));
    let rules = |agent| {
        let classification = classify_agent(&pack, agent);
        let ids = |entries: Vec<(DaiInputKind, &str, &str)>| -> Vec<String> {
            entries.into_iter().map(|e| e.1.to_owned()).collect()
        };
        (
            summary(&classification),
            ids(evidence(&classification.os_family)),
            ids(evidence(&classification.os_name)),
        )
    };
    let expected = |summary: &str, family: &[&str], name: &[&str]| {
        let owned = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        (summary.to_owned(), owned(family), owned(name))
    };
    assert_eq!(
        rules("Mozilla/5.0 (Windows NT 6.2)"),
        expected(
            "- windows:medium Windows 8:medium - -",
            &["ua-8", "ua-family"],
            &["ua-8"]
        )
    );
    assert_eq!(
        rules("Mozilla/5.0 (Windows NT 6.3)"),
        expected(
            "- windows:medium Windows 8.1:medium - -",
            &["ua-8.1", "ua-family"],
            &["ua-8.1"]
        )
    );
    // Another major, and no version at all, match the family row alone.
    for agent in ["Mozilla/5.0 (Windows NT 6.1)", "Mozilla/5.0 (Windows CE)"] {
        assert_eq!(
            rules(agent),
            expected("- windows:medium - - -", &["ua-family"], &[])
        );
    }
}

#[test]
fn ssdp_rules_match_the_server_and_other_bodies_match_nothing() {
    let pack = test_pack();
    let tv = classify(&pack, |inputs| inputs.add_body(&ssdp("My GLOBEX TV/1")));
    assert_eq!(summary(&tv), "media:medium - - - Globex:medium");
    assert_eq!(
        evidence(&tv.vendor),
        [(DaiInputKind::Ssdp, "ssdp-1", "My GLOBEX TV/1")]
    );
    let mut any = test_pack();
    any.ssdp[0].pattern = ".*".to_owned();
    let classification = classify(&any, |inputs| {
        inputs.add_body(&ssdp(""));
        inputs.add_body(&DaiObservationBody::DhcpServer {
            server_ip: IP,
            server_id: None,
        });
    });
    assert_eq!(summary(&classification), EMPTY);
}

#[test]
fn observed_values_are_cut_on_a_character_boundary() {
    let mut pack = test_pack();
    pack.ssdp[0].pattern = "end$".to_owned();
    // The 1,024th byte is inside a character.
    let server = format!("ab{}end", "\u{ac00}".repeat(400));
    let classification = classify(&pack, |inputs| inputs.add_body(&ssdp(&server)));
    let observed = evidence(&classification.vendor)[0].2;
    assert_eq!(observed.len(), 1022);
    assert!(server.starts_with(observed));
}

#[test]
fn without_a_pack_a_computed_device_is_empty() {
    let matcher = Matcher::new(Arc::default());
    assert!(!matcher.has_rules());
    let mut inputs = matcher.inputs();
    inputs.add_mac("00:00:5e:00:00:01");
    inputs.add_body(&ssdp("globex tv"));
    inputs.add_software(
        DaiSide::Server,
        DaiSoftwareSource::Ssh,
        "SSH-2.0-AcmeSwitch",
    );
    assert_eq!(
        inputs.classify(&DaiOperatorClassification::default(), None, NOW),
        DaiDeviceClassification {
            computed_at: Some(NOW),
            ..DaiDeviceClassification::default()
        }
    );
    let classification = classify(&test_pack(), |_| {});
    assert_eq!(summary(&classification), EMPTY);
    assert_eq!(
        classification.pack_version,
        Some("20261218.1".parse().unwrap())
    );
}

// ---- Choosing ----

#[test]
fn a_second_input_kind_raises_a_grade_one_step_and_a_second_row_does_not() {
    let pack = test_pack();
    // dhcp-2 and syn-1 both yield linux at low.
    let fingerprint = |ttl| {
        Dhcp {
            ip_ttl: Some(ttl),
            ..Dhcp::new(&[1, 3])
        }
        .body()
    };
    let one = classify(&pack, |inputs| inputs.add_body(&fingerprint(1)));
    assert_eq!(summary(&one), "- linux:low - - -");
    // Rows that differ only in what is not compared give one candidate.
    let rows = classify(&pack, |inputs| {
        inputs.add_body(&fingerprint(1));
        inputs.add_body(&fingerprint(2));
        inputs.add_body(&syn(64));
        inputs.add_body(&syn(64));
    });
    assert_eq!(summary(&rows), "- linux:medium - - -");
    assert_eq!(
        evidence(&rows.os_family)
            .into_iter()
            .map(|(input, rule, _)| (input, rule))
            .collect::<Vec<_>>(),
        [(DaiInputKind::Dhcp, "dhcp-2"), (DaiInputKind::Syn, "syn-1")]
    );
    let syns = classify(&pack, |inputs| {
        inputs.add_body(&syn(64));
        inputs.add_body(&syn(63));
    });
    assert_eq!(summary(&syns), "- linux:low - - -");
    assert_eq!(syns.os_family.evidence.len(), 2);

    // Three kinds raise one step too, and high stays high. The evidence is
    // ordered by each candidate's own grade first.
    let three = classify(&pack, |inputs| {
        inputs.add_body(&fingerprint(1));
        inputs.add_body(&syn(64));
        inputs.add_software(
            DaiSide::Server,
            DaiSoftwareSource::Ssh,
            "SSH-2.0-OpenSSH_9.6p1 Ubuntu",
        );
    });
    assert_eq!(summary(&three), "- linux:high Ubuntu:high - -");
    let inputs: Vec<_> = evidence(&three.os_family).iter().map(|e| e.0).collect();
    assert_eq!(
        inputs,
        [
            DaiInputKind::SshBanner,
            DaiInputKind::Dhcp,
            DaiInputKind::Syn
        ]
    );
}

#[test]
fn only_a_tie_at_the_highest_grade_is_a_conflict() {
    let pack = test_pack();
    let acme_mac = "00:00:5e:00:00:01";
    // Two medium types; the vendors Acme and Globex are at medium too.
    let tie = classify(&pack, |inputs| {
        inputs.add_body(&mdns(&[], &["model=Acme Cam"]));
        inputs.add_body(&ssdp("globex tv"));
    });
    assert_eq!(summary(&tie), "? - - - ?");
    assert_eq!(
        tie.vendor.conflict,
        [
            ("mdns-2", "Acme", DaiInputKind::Mdns, "model=Acme Cam"),
            ("ssdp-1", "Globex", DaiInputKind::Ssdp, "globex tv")
        ]
        .map(|(rule, value, input, observed)| DaiConflictCandidate {
            value: value.to_owned(),
            grade: MEDIUM,
            evidence: DaiInferenceEvidence {
                input,
                rule_id: Some(rule.to_owned()),
                observed: observed.to_owned(),
            },
        })
    );
    // The MAC raises Acme, which resolves the conflict of the vendor only,
    // and is evidence of the value with its own lower grade.
    let resolved = classify(&pack, |inputs| {
        inputs.add_body(&mdns(&[], &["model=Acme Cam"]));
        inputs.add_body(&ssdp("globex tv"));
        inputs.add_mac(acme_mac);
    });
    assert_eq!(summary(&resolved), "? - - - Acme:high");
    let rules: Vec<_> = evidence(&resolved.vendor).iter().map(|e| e.1).collect();
    assert_eq!(rules, ["mdns-2", "oui-1"]);
    // A lower grade conflicts with nothing.
    let below = classify(&pack, |inputs| {
        inputs.add_body(&ssdp("globex tv"));
        inputs.add_mac(acme_mac);
    });
    assert_eq!(summary(&below), "media:medium - - - Globex:medium");
    assert_eq!(below.vendor.evidence.len(), 1);

    // A raise creates a conflict: Acme at low from two kinds against Globex
    // at medium from one. The candidates keep their own grades.
    let mut pack = test_pack();
    pack.mdns[1].grade = LOW;
    let raised = classify(&pack, |inputs| {
        inputs.add_body(&mdns(&[], &["model=Acme Cam"]));
        inputs.add_body(&ssdp("globex tv"));
        inputs.add_mac(acme_mac);
    });
    assert_eq!(summary(&raised), "media:medium - - - ?");
    let candidates: Vec<_> = raised
        .vendor
        .conflict
        .iter()
        .map(|c| (c.value.as_str(), c.grade, c.evidence.input))
        .collect();
    assert_eq!(
        candidates,
        [
            ("Globex", MEDIUM, DaiInputKind::Ssdp),
            ("Acme", LOW, DaiInputKind::Oui),
            ("Acme", LOW, DaiInputKind::Mdns),
        ]
    );
}

#[test]
fn the_os_is_chosen_from_the_family_down() {
    let ssdp_rule = |id: &str, pattern: &str, json: &str, grade| PackPatternRule {
        id: id.to_owned(),
        pattern: pattern.to_owned(),
        result: result(json),
        grade,
    };
    let mut pack = test_pack();
    for (kind, value, family, os_name) in [
        (
            PackNormalizeKind::OsName,
            "Debian",
            Some(DaiOsFamily::Linux),
            None,
        ),
        (PackNormalizeKind::OsVersion, "12", None, Some("Debian")),
        (PackNormalizeKind::OsVersion, "22.04", None, Some("Ubuntu")),
    ] {
        pack.normalize.push(PackNormalizeRow {
            kind,
            value: value.to_owned(),
            family,
            os_name: os_name.map(ToOwned::to_owned),
            display: None,
        });
    }
    pack.ssdp = vec![
        ssdp_rule(
            "a",
            "android",
            r#"{"os_name":"Android","os_version":"14"}"#,
            HIGH,
        ),
        ssdp_rule(
            "d",
            "debian",
            r#"{"os_name":"Debian","os_version":"12"}"#,
            MEDIUM,
        ),
        ssdp_rule("l", "linux", r#"{"os_family":"linux"}"#, HIGH),
        ssdp_rule("u", "ubuntu", r#"{"os_name":"Ubuntu"}"#, MEDIUM),
        ssdp_rule(
            "v",
            "noble",
            r#"{"os_name":"Ubuntu","os_version":"24.04"}"#,
            LOW,
        ),
        ssdp_rule(
            "w",
            "jammy",
            r#"{"os_name":"Ubuntu","os_version":"22.04"}"#,
            LOW,
        ),
    ];
    let of = |texts: &[&str]| {
        let classification = classify(&pack, |inputs| {
            for text in texts {
                inputs.add_body(&ssdp(text));
            }
        });
        summary(&classification)
    };
    // A name alone yields its family, at the same grade.
    assert_eq!(of(&["ubuntu"]), "- linux:medium Ubuntu:medium - -");
    assert_eq!(of(&["android"]), "- android:high Android:high 14:high -");
    // A name of another family is left out, whatever its grade.
    assert_eq!(of(&["linux", "android"]), "- ? - - -");
    let android = of(&["android", "ubuntu"]);
    assert_eq!(android, "- android:high Android:high 14:high -");
    // So is a version of another name, and it conflicts with none.
    assert_eq!(
        of(&["ubuntu", "noble"]),
        "- linux:medium Ubuntu:medium 24.04:low -"
    );
    assert_eq!(
        of(&["debian", "noble"]),
        "- linux:medium Debian:medium 12:medium -"
    );
    // Without a chosen name there is no version, without a family no name.
    assert_eq!(of(&["debian", "ubuntu"]), "- linux:medium ? - -");
    assert_eq!(of(&["linux"]), "- linux:high - - -");
    assert_eq!(of(&["noble", "jammy"]), "- linux:low Ubuntu:low ? -");
    // Two families in conflict: one candidate of each, the names none.
    pack.ssdp[0].grade = MEDIUM;
    let conflict = classify(&pack, |inputs| inputs.add_body(&ssdp("android ubuntu")));
    assert_eq!(summary(&conflict), "- ? - - -");
    assert_eq!(conflict.os_family.conflict.len(), 2);

    // A candidate left out does not raise a grade either: the TCP rule
    // yields the name under another family.
    let mut pack = test_pack();
    pack.ssdp = vec![
        ssdp_rule("l", "linux", r#"{"os_family":"linux"}"#, HIGH),
        ssdp_rule("u", "linux", r#"{"os_name":"Ubuntu"}"#, LOW),
    ];
    pack.syn[0].result = result(r#"{"os_name":"Android"}"#);
    let left_out = classify(&pack, |inputs| {
        inputs.add_body(&ssdp("linux"));
        inputs.add_body(&syn(64));
    });
    assert_eq!(summary(&left_out), "- linux:high Ubuntu:low - -");
}

#[test]
fn at_most_16_entries_are_kept_the_first_of_their_order() {
    // Evidence: 20 banners of one rule, and a MAC of a lower grade.
    let pack = test_pack();
    let banners: Vec<String> = (10..30)
        .map(|n| format!("SSH-2.0-AcmeSwitch-{n}"))
        .collect();
    let of = |order: &mut dyn Iterator<Item = &String>| {
        classify(&pack, |inputs| {
            inputs.add_mac("00:00:5e:00:00:01");
            for banner in order {
                inputs.add_software(DaiSide::Server, DaiSoftwareSource::Ssh, banner);
            }
        })
    };
    let classification = of(&mut banners.iter());
    assert_eq!(summary(&classification), "network:medium - - - Acme:high");
    let observed: Vec<_> = evidence(&classification.vendor)
        .iter()
        .map(|e| e.2.to_owned())
        .collect();
    assert_eq!(observed, banners[..16]);
    assert_eq!(of(&mut banners.iter().rev()), classification);

    // A conflict of 17 values, one rule each: the last has no entry left.
    let mut pack = test_pack();
    pack.ssdp.clear();
    for n in 10..27 {
        let vendor = format!("Vendor {n}");
        define_vendor(&mut pack, &vendor);
        let rule = ssdp_vendor(&format!("tie-{n}"), &format!("v{n}"), &vendor, MEDIUM);
        pack.ssdp.push(rule);
    }
    let of = |order: &mut dyn Iterator<Item = i32>| {
        classify(&pack, |inputs| {
            for n in order {
                inputs.add_body(&ssdp(&format!("v{n}")));
            }
        })
    };
    let tied = of(&mut (10..27));
    assert_eq!(summary(&tied), "- - - - ?");
    let values: Vec<_> = tied.vendor.conflict.iter().map(|c| &c.value).collect();
    let expected: Vec<String> = (10..26).map(|n| format!("Vendor {n}")).collect();
    assert_eq!(values, expected.iter().collect::<Vec<_>>());
    assert_eq!(of(&mut (10..27).rev()), tied);

    // A value is in conflict with one whose candidates are all past the
    // limit.
    pack.ssdp.push(ssdp_vendor("a", "^x", "Acme", MEDIUM));
    let classification = classify(&pack, |inputs| {
        for n in 0..20 {
            inputs.add_body(&ssdp(&format!("x{}", n + 30)));
        }
        inputs.add_body(&ssdp("v10"));
    });
    assert_eq!(summary(&classification), "- - - - ?");
    assert_eq!(classification.vendor.conflict.len(), 16);
    assert!(
        classification
            .vendor
            .conflict
            .iter()
            .all(|candidate| candidate.value == "Acme")
    );
}

// ---- What an operator set ----

#[test]
fn a_set_field_wins_and_the_open_ones_follow_it() {
    let rule = |id: &str, json: &str, grade| PackPatternRule {
        id: id.to_owned(),
        pattern: id.to_owned(),
        result: result(json),
        grade,
    };
    let mut pack = test_pack();
    for (kind, value, family, os_name) in [
        (
            PackNormalizeKind::OsName,
            "Debian",
            Some(DaiOsFamily::Linux),
            None,
        ),
        (PackNormalizeKind::OsVersion, "12", None, Some("Debian")),
    ] {
        pack.normalize.push(PackNormalizeRow {
            kind,
            value: value.to_owned(),
            family,
            os_name: os_name.map(ToOwned::to_owned),
            display: None,
        });
    }
    pack.ssdp = vec![
        rule("a", r#"{"os_name":"Android","os_version":"14"}"#, HIGH),
        rule("d", r#"{"os_name":"Debian","os_version":"12"}"#, MEDIUM),
        rule("m", r#"{"device_type":"media","vendor":"Globex"}"#, MEDIUM),
        rule("p", r#"{"device_type":"printer","vendor":"Acme"}"#, MEDIUM),
        rule("u", r#"{"os_name":"Ubuntu","os_version":"24.04"}"#, MEDIUM),
        rule("w", r#"{"os_name":"Ubuntu"}"#, LOW),
    ];
    let none = DaiOperatorClassification::default;
    let of = |texts: &[&str], set: DaiOperatorClassification| {
        let classification = classify_set(&pack, &set, |inputs| {
            for text in texts {
                inputs.add_body(&ssdp(text));
            }
        });
        summary(&classification)
    };
    let name = |name: &str, version: Option<&str>| DaiOperatorClassification {
        os_family: Some(DaiOsFamily::Linux),
        os_name: Some(name.to_owned()),
        os_version: version.map(ToOwned::to_owned),
        ..none()
    };
    let family = |family| DaiOperatorClassification {
        os_family: Some(family),
        ..none()
    };

    // The name in conflict is set: the version is that of its own rules.
    assert_eq!(of(&["u", "d"], none()), "- linux:medium ? - -");
    let ubuntu = "- linux:set Ubuntu:set 24.04:medium -";
    assert_eq!(of(&["u", "d"], name("Ubuntu", None)), ubuntu);
    assert_eq!(
        of(&["u", "d"], name("Debian", None)),
        "- linux:set Debian:set 12:medium -"
    );
    // Also against a family of a higher grade.
    assert_eq!(of(&["u", "a"], name("Ubuntu", None)), ubuntu);
    // A version of a rule of another name fills nothing.
    for texts in [&["d"][..], &["w", "d"], &[]] {
        assert_eq!(
            of(texts, name("Ubuntu", None)),
            "- linux:set Ubuntu:set - -"
        );
    }
    assert_eq!(
        of(&["u", "a"], name("Debian", Some("12"))),
        "- linux:set Debian:set 12:set -"
    );

    // Under a set family, only its names count.
    assert_eq!(
        of(&["u", "a"], family(DaiOsFamily::Linux)),
        "- linux:set Ubuntu:medium 24.04:medium -"
    );
    assert_eq!(
        of(&["u", "d", "a"], family(DaiOsFamily::Linux)),
        "- linux:set ? - -"
    );
    assert_eq!(
        of(&["u", "a"], family(DaiOsFamily::Windows)),
        "- windows:set - - -"
    );

    // The type and the vendor are each on their own.
    let device_type = DaiOperatorClassification {
        device_type: Some(DaiDeviceType::Server),
        ..none()
    };
    let vendor = DaiOperatorClassification {
        vendor: Some("Initech".to_owned()),
        ..none()
    };
    assert_eq!(of(&["m", "p"], none()), "? - - - ?");
    assert_eq!(of(&["m", "p"], device_type), "server:set - - - ?");
    assert_eq!(of(&["m"], vendor), "media:medium - - - Initech:set");
}

fn role_pack(rows: serde_json::Value) -> ClassificationPack {
    let mut pack = test_pack();
    pack.roles = serde_json::from_value(rows).unwrap();
    pack
}

#[test]
fn role_conditions_use_the_whole_device_and_exact_protocols_and_names() {
    let pack = role_pack(serde_json::json!([{
        "id":"whole", "role":"printer", "grade":"high",
        "all_services":[{"port":88,"proto":"tcp"},{"port":389,"proto":"tcp"}],
        "any_service":[{"port":53,"proto":"udp"}],
        "any_mdns_service":["_printer._tcp"], "dhcp_server":false,
        "dhcp_vendor_class":"^(Print|ff)$"
    }]));
    for missing in 0..8 {
        let result = classify(&pack, |inputs| {
            if missing != 1 {
                inputs.add_service(88, 6);
            }
            inputs.add_service(389, if missing == 2 { 17 } else { 6 });
            if missing != 3 {
                inputs.add_service(53, 17);
            }
            let name = if missing == 4 {
                "_printer._tcp.local"
            } else {
                "_printer._tcp"
            };
            inputs.add_body(&mdns(&[name], &[]));
            inputs.add_body(&mdns(&[name], &[]));
            inputs.set_dhcp_server(missing == 5);
            let mut dhcp = Dhcp::new(&[]);
            dhcp.class_id = match missing {
                6 => vec![],
                7 => vec![0xff],
                _ => b"Print".to_vec(),
            };
            inputs.add_body(&dhcp.body());
        });
        if missing == 0 || missing == 7 {
            assert_eq!(result.roles.len(), 1);
            let role = &result.roles[0];
            assert_eq!(role.grade, Some(HIGH));
            assert_eq!(role.evidence.len(), 6);
            assert_eq!(result.device_type.value(), Some(&DaiDeviceType::Printer));
            assert_eq!(result.device_type.inferred.unwrap().grade, Some(MEDIUM));
        } else {
            assert!(result.roles.is_empty(), "case {missing}");
        }
    }
    for condition in ["all_services", "any_service", "any_mdns_service"] {
        let mut row =
            serde_json::json!({"id":"empty","role":"dns_server","grade":"low","dhcp_server":false});
        row[condition] = serde_json::json!([]);
        let pack = role_pack(serde_json::json!([row]));
        assert_eq!(classify(&pack, |_| {}).roles, []);
    }
}

#[test]
fn roles_aggregate_without_raising_and_overrides_replace_or_remove() {
    let mut rows = Vec::new();
    for n in 0..20 {
        rows.push(serde_json::json!({"id":format!("r{n:02}"),"role":"dns_server","grade":if n==0 {"high"} else {"medium"},"dhcp_server":false}));
    }
    let pack = role_pack(serde_json::json!(rows));
    let result = classify(&pack, |_| {});
    assert_eq!(result.roles.len(), 1);
    assert_eq!(result.roles[0].grade, Some(HIGH));
    assert_eq!(result.roles[0].evidence.len(), 16);
    assert_eq!(result.device_type.evidence.len(), 16);
    let set = DaiOperatorClassification {
        add_roles: [DaiDeviceRole::DnsServer].into(),
        ..Default::default()
    };
    let added = classify_set(&pack, &set, |_| {});
    assert_eq!(added.roles[0].grade, None);
    assert_eq!(added.roles[0].origin, DaiInferenceOrigin::DeviceOperator);
    assert_eq!(added.roles[0].evidence, []);
    assert_eq!(added.device_type.evidence[0].rule_id, None);
    let set = DaiOperatorClassification {
        remove_roles: set.add_roles,
        ..Default::default()
    };
    let removed = classify_set(&pack, &set, |_| {});
    assert_eq!(removed.roles, []);
    assert!(removed.device_type.value().is_none());
    assert_eq!(result, classify(&pack, |_| {}));
}

#[test]
fn role_type_candidates_keep_all_grades_and_respect_existing_types() {
    for role in [
        "domain_controller",
        "dns_server",
        "dhcp_server",
        "printer",
        "iot_candidate",
    ] {
        for grade in ["low", "medium", "high"] {
            let pack = role_pack(
                serde_json::json!([{"id":"r","role":role,"grade":grade,"dhcp_server":false}]),
            );
            let result = classify(&pack, |_| {});
            if role == "iot_candidate" {
                assert!(result.device_type.value().is_none());
                continue;
            }
            assert_eq!(
                result.device_type.inferred.as_ref().unwrap().grade,
                Some(if grade == "low" { LOW } else { MEDIUM })
            );
            let set = DaiOperatorClassification {
                device_type: Some(DaiDeviceType::Iot),
                ..Default::default()
            };
            assert_eq!(
                classify_set(&pack, &set, |_| {}).device_type.value(),
                Some(&DaiDeviceType::Iot)
            );
        }
    }
    for grade in ["low", "medium", "high"] {
        let pack = role_pack(serde_json::json!([
            {"id":"s","role":"dns_server","grade":grade,"dhcp_server":false},
            {"id":"p","role":"printer","grade":"medium","dhcp_server":false}
        ]));
        let result = classify(&pack, |_| {});
        assert!(result.device_type.in_conflict());
        assert_eq!(result.device_type.conflict.len(), 2);
    }
    let matcher = Matcher::new(Arc::new(ClassificationTables::default()));
    let set = DaiOperatorClassification {
        add_roles: [DaiDeviceRole::Printer].into(),
        ..Default::default()
    };
    let result = matcher.inputs().classify(&set, None, NOW);
    assert_eq!(result.roles[0].origin, DaiInferenceOrigin::DeviceOperator);
    assert_eq!(result.device_type.value(), Some(&DaiDeviceType::Printer));
    assert_eq!(
        result.device_type.inferred.unwrap().origin,
        DaiInferenceOrigin::Pack
    );
}

#[test]
fn any_pack_type_candidate_prevents_role_fallback() {
    let mut pack = role_pack(serde_json::json!([
        {"id":"role","role":"dns_server","grade":"high","dhcp_server":false}
    ]));
    for rule in &mut pack.mdns {
        rule.grade = LOW;
    }
    let result = classify(&pack, |inputs| inputs.add_body(&mdns(&["_ipp._tcp"], &[])));
    assert_eq!(result.device_type.value(), Some(&DaiDeviceType::Printer));
    assert_eq!(result.device_type.inferred.unwrap().grade, Some(LOW));
    assert!(
        result
            .device_type
            .evidence
            .iter()
            .all(|entry| entry.input != DaiInputKind::Role)
    );
    pack.ssdp[0].grade = LOW;
    let result = classify(&pack, |inputs| {
        inputs.add_body(&mdns(&["_ipp._tcp"], &[]));
        inputs.add_body(&ssdp("Globex TV"));
    });
    assert!(result.device_type.in_conflict());
    assert_eq!(result.device_type.conflict.len(), 2);
    assert!(
        result
            .device_type
            .conflict
            .iter()
            .all(|candidate| candidate.evidence.input != DaiInputKind::Role)
    );
}

#[test]
fn role_evidence_is_bounded_and_input_order_does_not_raise_the_grade() {
    let pack = role_pack(serde_json::json!([
        {"id":"r","role":"iot_candidate","grade":"medium", "dhcp_server":false,
         "any_mdns_service":["_thing._udp"], "dhcp_vendor_class":"^x"}
    ]));
    let mut dhcp = Dhcp::new(&[]);
    dhcp.class_id = vec![b'x'; 2048];
    let a = classify(&pack, |inputs| {
        inputs.add_body(&dhcp.body());
        inputs.add_body(&mdns(&["_thing._udp"], &[]));
    });
    let b = classify(&pack, |inputs| {
        inputs.add_body(&mdns(&["_thing._udp"], &[]));
        inputs.add_body(&dhcp.body());
        inputs.add_body(&dhcp.body());
    });
    assert_eq!(a, b);
    assert_eq!(a.roles[0].grade, Some(MEDIUM));
    assert_eq!(a.roles[0].evidence.len(), 3);
    assert_eq!(
        a.roles[0].evidence.iter().map(|e| e.observed.len()).max(),
        Some(1024)
    );
}

#[test]
fn software_product_extraction() {
    let mut pack = test_pack();
    pack.products.push(PackProductRow {
        source: "other".into(),
        name: "Firefox".into(),
        product: "dropbear".into(),
    });
    let unmapped = Matcher::new(Arc::new(
        ClassificationTables::compile(pack.clone()).unwrap(),
    ));
    assert_eq!(
        unmapped.software_products(
            DaiSide::Client,
            DaiSoftwareSource::HttpUserAgent,
            "Firefox/120.0"
        ),
        Vec::<(String, Option<String>)>::new()
    );
    assert_eq!(
        unmapped.software_products(
            DaiSide::Client,
            DaiSoftwareSource::TlsCertSubject,
            "Firefox/120.0"
        ),
        Vec::<(String, Option<String>)>::new()
    );
    pack.products.push(PackProductRow {
        source: "uap-core".into(),
        name: "Firefox".into(),
        product: "openssh".into(),
    });
    pack.ua_regexes["user_agent_parsers"] = serde_json::json!([
        {"regex": "(Firefox)(?:/(\\d+)\\.(\\d+)(?:\\.(\\d+)\\.(\\d+))?)?"}
    ]);
    pack.ssh.push(serde_json::from_value(serde_json::json!({
        "id": "optional", "pattern": "^Optional(?:_(.*))?$", "product": "dropbear", "version_group": 1, "grade": "medium"
    })).unwrap());
    let matcher = Matcher::new(Arc::new(ClassificationTables::compile(pack).unwrap()));
    for (text, version) in [
        ("Firefox/120.0.6099.2", Some("120.0.6099.2")),
        ("Firefox/120.0", Some("120.0")),
        ("Firefox", None),
    ] {
        assert_eq!(
            matcher.software_products(DaiSide::Client, DaiSoftwareSource::HttpUserAgent, text),
            vec![("openssh".into(), version.map(str::to_owned))]
        );
        assert_eq!(
            matcher.software_products(DaiSide::Server, DaiSoftwareSource::HttpUserAgent, text),
            Vec::<(String, Option<String>)>::new()
        );
    }
    assert_eq!(
        matcher.software_products(
            DaiSide::Client,
            DaiSoftwareSource::HttpUserAgent,
            "Chrome/1"
        ),
        Vec::<(String, Option<String>)>::new()
    );
    for side in [DaiSide::Client, DaiSide::Server] {
        for (text, product, version) in [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu", "openssh", Some("9.6p1")),
            ("SSH-2.0-dropbear", "dropbear", None),
            ("SSH-2.0-Optional", "dropbear", None),
            ("SSH-2.0-Optional_", "dropbear", None),
        ] {
            assert_eq!(
                matcher.software_products(side, DaiSoftwareSource::Ssh, text),
                vec![(product.into(), version.map(str::to_owned))]
            );
        }
        for text in ["SSH-2.0-AcmeSwitch", "SSH-2.0-unknown"] {
            assert_eq!(
                matcher.software_products(side, DaiSoftwareSource::Ssh, text),
                Vec::<(String, Option<String>)>::new()
            );
        }
    }
    let matcher = Matcher::new(Arc::new(ClassificationTables::default()));
    assert_eq!(
        matcher.software_products(DaiSide::Server, DaiSoftwareSource::Ssh, "SSH-2.0-dropbear"),
        Vec::<(String, Option<String>)>::new()
    );
}

#[test]
fn software_product_versions_stop_at_empty_or_absent_parts() {
    let mut pack = test_pack();
    pack.products.push(PackProductRow {
        source: "uap-core".into(),
        name: "Firefox".into(),
        product: "openssh".into(),
    });
    // Later captures must not fill a hole in an earlier version part.
    pack.ua_regexes["user_agent_parsers"] = serde_json::json!([
        {"regex": "(Firefox)/(\\d*)\\.(\\d*)\\.(\\d+)\\.(\\d+)"},
        {"regex": "(Firefox)/(\\d+)(?:-(\\d+))?\\.(\\d+)\\.(\\d+)"}
    ]);
    let matcher = Matcher::new(Arc::new(ClassificationTables::compile(pack).unwrap()));
    for (text, version) in [
        ("Firefox/.2.3.4", None),
        ("Firefox/1..3.4", Some("1")),
        ("Firefox/1.3.4", Some("1")),
    ] {
        assert_eq!(
            matcher.software_products(DaiSide::Client, DaiSoftwareSource::HttpUserAgent, text),
            vec![("openssh".into(), version.map(str::to_owned))]
        );
    }
}
