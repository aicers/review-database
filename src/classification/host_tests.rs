//! Tests of pack format 3 and of the self-report: what the texts of a host
//! become by its two files, and how it goes between an operator's values and
//! those of the pack.

use review_protocol::types::{DaiHostHardwareRow, DaiHostOsRow, DaiObservationBody};
use uuid::Uuid;

use super::{
    pack::{HOST_OS, HOST_VENDOR, NORMALIZE},
    tests::{host_files, host_pack, parse, test_pack},
    *,
};

const WINDOWS: Option<DaiOsFamily> = Some(DaiOsFamily::Windows);
const LINUX: Option<DaiOsFamily> = Some(DaiOsFamily::Linux);

fn endpoint() -> Uuid {
    Uuid::from_u128(1)
}

fn compile(pack: &ClassificationPack) -> ClassificationTables {
    pack.check().unwrap();
    ClassificationTables::compile(pack.clone()).unwrap()
}

fn os_row() -> DaiHostOsRow {
    DaiHostOsRow {
        name: None,
        version: None,
        build: None,
        last_boot: None,
        kernel_release: None,
        edition: None,
        install_time: None,
        domain: None,
        domain_role: None,
    }
}

fn some(text: &str) -> Option<String> {
    (text != "-").then(|| text.to_owned())
}

/// Returns the row of a Windows host, `-` for a column it did not report.
fn windows(name: &str, build: &str, edition: &str) -> DaiHostOsRow {
    DaiHostOsRow {
        name: some(name),
        build: some(build),
        edition: some(edition),
        ..os_row()
    }
}

fn linux(name: &str, version: &str) -> DaiHostOsRow {
    DaiHostOsRow {
        name: some(name),
        version: some(version),
        ..os_row()
    }
}

fn hardware(vendor: Option<&str>) -> DaiHostHardwareRow {
    DaiHostHardwareRow {
        vendor: vendor.map(ToOwned::to_owned),
        model: None,
        r#virtual: None,
    }
}

/// Returns the OS name and version `tables` give the host with the row `os`,
/// `-` for none.
fn os_of(tables: &ClassificationTables, family: Option<DaiOsFamily>, os: &DaiHostOsRow) -> String {
    let report = SelfReport::new(tables, endpoint(), family, Some(os), None);
    assert_eq!(report.os_family, family);
    let or_none = |text: Option<String>| text.unwrap_or_else(|| "-".to_owned());
    format!("{}/{}", or_none(report.os_name), or_none(report.os_version))
}

// ---- The checks of the two files ----

/// Asserts that the pack with the row `row` appended to `file` is refused,
/// naming the file and the row `subject`, for `reason`.
fn assert_refused(file: &'static str, row: &str, subject: &str, reason: &str) {
    let mut files = host_files();
    let text = files.get_mut(file).unwrap();
    text.push_str(row);
    text.push('\n');
    let error = parse(&files).and_then(|pack| pack.check()).unwrap_err();
    let ClassificationPackError::InvalidPack {
        file: named,
        subject: found,
        reason: given,
    } = &error
    else {
        panic!("{row}: {error}");
    };
    assert_eq!((*named, found.as_deref()), (file, Some(subject)), "{error}");
    assert!(given.contains(reason), "{row}: {error}");
}

#[test]
fn a_host_vendor_row_is_refused_for_each_reason() {
    for (row, subject, reason) in [
        (
            r#"{"id":"x","match":" \t","vendor":"Dell"}"#,
            "x",
            "match is blank",
        ),
        (
            r#"{"id":"x","match":"Initech","vendor":"Initech"}"#,
            "x",
            "vendor \"Initech\" has no row",
        ),
        (
            r#"{"id":"x","match":" DELL inc. ","vendor":"Acme"}"#,
            "x",
            "the same match",
        ),
        (
            r#"{"id":"x","match":"A","vendor":"Acme","evidence":"y"}"#,
            "x",
            "unknown field `evidence`",
        ),
        (
            r#"{"id":"x","vendor":"Acme"}"#,
            "x",
            "missing field `match`",
        ),
        (
            r#"{"id":"oui-1","match":"A","vendor":"Acme"}"#,
            "oui-1",
            "already used in oui.jsonl",
        ),
        (
            r#"{"id":"hv-1","match":"A","vendor":"Acme"}"#,
            "hv-1",
            "already used in host_vendor.jsonl",
        ),
    ] {
        assert_refused(HOST_VENDOR, row, subject, reason);
    }
}

#[test]
fn a_host_os_row_is_refused_for_each_reason() {
    for (columns, reason) in [
        (
            r#""os_family":"windows","name":" ","os_name":"Windows 10""#,
            "name is blank",
        ),
        (
            r#""os_family":"windows","name":"A","editions":[],"os_name":"Windows 10""#,
            "editions is an empty list",
        ),
        (
            r#""os_family":"windows","name":"A","editions":["Pro"," "],"os_name":"Windows 10""#,
            "editions has a blank entry",
        ),
        (
            r#""os_family":"linux","name":"A","version_parts":0,"os_name":"Ubuntu""#,
            "version_parts is 0",
        ),
        (
            r#""os_family":"windows","name":"A","version_parts":1,"os_name":"Windows 10""#,
            "has version_parts",
        ),
        (
            r#""os_family":"linux","name":"A","build":1,"os_name":"Ubuntu""#,
            "has build",
        ),
        (
            r#""os_family":"linux","name":"A","editions":["Pro"],"os_name":"Ubuntu""#,
            "has editions",
        ),
        (
            r#""os_family":"linux","name":"A","os_name":"Ubuntu","os_version":"24.04""#,
            "has os_version",
        ),
        (
            r#""os_family":"android","name":"A","os_name":"Android""#,
            "os_family is android",
        ),
        (
            r#""os_family":"windows","name":"A","os_name":"Windows 3""#,
            "OS name \"Windows 3\" has no row",
        ),
        (
            r#""os_family":"windows","name":"A","os_name":"Windows 10","os_version":"1""#,
            "OS version \"1\" has no row",
        ),
        (
            r#""os_family":"windows","name":"A","os_name":"Ubuntu""#,
            "the family of OS name \"Ubuntu\" is linux",
        ),
        // The same family, name and build, or none, as another row.
        (
            r#""os_family":"windows","name":" windows 10 ","os_name":"Windows 10""#,
            "the same os_family, name and build",
        ),
        (
            r#""os_family":"windows","name":"Windows 10","build":19044,"os_name":"Windows 10""#,
            "the same os_family, name and build",
        ),
        (
            r#""os_family":"windows","name":"Windows 10","build":19044,"editions":["Pro"," enterprise ltsc"],"os_name":"Windows 10""#,
            "the same os_family, name and build",
        ),
        (
            r#""os_family":"linux","name":"UBUNTU","os_name":"Ubuntu""#,
            "the same os_family, name and build",
        ),
        (
            r#""os_family":"windows","name":"A","os_name":"Windows 10","evidence":"y""#,
            "unknown field `evidence`",
        ),
        (
            r#""os_family":"windows","name":"A","build":"19045","os_name":"Windows 10""#,
            "invalid type",
        ),
    ] {
        assert_refused(HOST_OS, &format!(r#"{{"id":"x",{columns}}}"#), "x", reason);
    }
    let taken = r#"{"id":"hv-1","os_family":"linux","name":"A","os_name":"Ubuntu"}"#;
    assert_refused(HOST_OS, taken, "hv-1", "already used in host_vendor.jsonl");

    // What differs in one of them is another row.
    for columns in [
        r#""os_family":"windows","name":"Windows 10","build":1,"os_name":"Windows 10""#,
        r#""os_family":"windows","name":"Windows 10","build":19044,"editions":["Pro"],"os_name":"Windows 10""#,
        r#""os_family":"linux","name":"Windows 10","os_name":"Ubuntu""#,
    ] {
        let mut files = host_files();
        let text = files.get_mut(HOST_OS).unwrap();
        *text = format!(r#"{text}{{"id":"x",{columns}}}"#);
        parse(&files).unwrap().check().unwrap();
    }
}

#[test]
fn a_pack_of_format_2_has_no_host_rows() {
    for file in [HOST_VENDOR, HOST_OS] {
        let mut pack = host_pack();
        pack.manifest.format = 2;
        if file == HOST_VENDOR {
            pack.host_os.clear();
        } else {
            pack.host_vendor.clear();
        }
        let error = pack.check().unwrap_err();
        assert!(
            matches!(&error, ClassificationPackError::InvalidPack { file: named, subject: None, .. } if *named == file),
            "{error}"
        );
    }
}

// ---- Windows and Linux ----

#[test]
fn a_windows_host_has_the_name_and_version_of_its_row() {
    let pack = host_pack();
    let mut reversed = pack.clone();
    reversed.host_os.reverse();
    for tables in [compile(&pack), compile(&reversed)] {
        for (name, build, edition, expected) in [
            ("Windows 10 Pro", "19045", "Pro", "Windows 10/22H2"),
            ("Windows 10 Pro", "19045.3803", "Pro", "Windows 10/22H2"),
            ("  WINDOWS 10 pro ", " 19045.1 ", "-", "Windows 10/22H2"),
            // An unknown and an absent build leave the row without one.
            ("Windows 10 Pro", "1", "Pro", "Windows 10/-"),
            ("Windows 10 Pro", "x.19045", "Pro", "Windows 10/-"),
            ("Windows 10 Pro", "-", "Pro", "Windows 10/-"),
            // A listed edition, then an unlisted and an absent one.
            (
                "Windows 10 Enterprise LTSC",
                "19044.1",
                " enterprise ltsc",
                "Windows 10/21H2 LTSC",
            ),
            (
                "Windows 10",
                "19044",
                "IoT Enterprise LTSC",
                "Windows 10/21H2 LTSC",
            ),
            ("Windows 10", "19044", "Enterprise", "Windows 10/21H2"),
            ("Windows 10", "19044", "-", "Windows 10/21H2"),
            // The editions count only with the build beside them.
            ("Windows 10", "19045", "Enterprise LTSC", "Windows 10/22H2"),
            // Names of which one is the start of the other.
            (
                "Windows Server 2012",
                "9200",
                "Standard",
                "Windows Server 2012/-",
            ),
            (
                "Windows Server 2012 R2",
                "9600",
                "Standard",
                "Windows Server 2012 R2/-",
            ),
            (
                "windows server 2012 r2 datacenter",
                "-",
                "-",
                "Windows Server 2012 R2/-",
            ),
            // Nothing matches.
            ("Windows 1", "19045", "Pro", "-/-"),
            ("My Windows 10", "19045", "Pro", "-/-"),
            ("", "19045", "Pro", "-/-"),
            ("-", "19045", "Pro", "-/-"),
        ] {
            let row = windows(name, build, edition);
            assert_eq!(
                os_of(&tables, WINDOWS, &row),
                expected,
                "{name} {build} {edition}"
            );
            // A row counts for its family only.
            assert_eq!(os_of(&tables, LINUX, &row), "-/-");
            assert_eq!(os_of(&tables, None, &row), "-/-");
        }
    }
}

#[test]
fn editions_go_before_a_longer_name_and_that_before_a_build() {
    let mut pack = host_pack();
    let row = |id: &str, name: &str, build, editions: Option<&str>, version: &str| PackHostOsRule {
        id: id.to_owned(),
        os_family: DaiOsFamily::Windows,
        name: name.to_owned(),
        build,
        editions: editions.map(|edition| vec![edition.to_owned()]),
        version_parts: None,
        os_name: "Windows 10".to_owned(),
        os_version: Some(version.to_owned()),
    };
    let rows = [
        row("edition", "Windows", None, Some("Pro"), "21H2 LTSC"),
        row("long", "Windows 10 Pro", None, None, "21H2"),
        row("build", "Windows 10", Some(5), None, "22H2"),
    ];
    let host = windows("Windows 10 Pro", "5", "Pro");
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        pack.host_os = order.map(|index| rows[index].clone()).to_vec();
        let mut found = Vec::new();
        for gone in ["", "edition", "long"] {
            pack.host_os.retain(|row| row.id != gone);
            found.push(os_of(&compile(&pack), WINDOWS, &host));
        }
        let expected = ["Windows 10/21H2 LTSC", "Windows 10/21H2", "Windows 10/22H2"];
        assert_eq!(found, expected, "{order:?}");
    }
}

#[test]
fn a_linux_version_is_cut_to_its_parts_and_left_out_if_unknown() {
    let tables = compile(&host_pack());
    for (name, version, expected) in [
        ("Ubuntu", "22.04.3", "Ubuntu/22.04"),
        ("Ubuntu", "22.04", "Ubuntu/22.04"),
        (" UBUNTU ", " 22.04.3 ", "Ubuntu/22.04"),
        ("Debian GNU/Linux", "12.5", "Debian/12"),
        ("Debian GNU/Linux", "12", "Debian/12"),
        // Fewer parts than asked for, and versions the pack does not know.
        ("Ubuntu", "22", "Ubuntu/-"),
        ("Ubuntu", "21.10.1", "Ubuntu/-"),
        ("Debian GNU/Linux", "", "Debian/-"),
        ("Debian GNU/Linux", "-", "Debian/-"),
        // A row without parts gives the name alone.
        ("Rolling Linux", "12", "Rolling/-"),
        // The whole name counts.
        ("Ubuntu Core", "22.04", "-/-"),
        ("Ubunt", "22.04", "-/-"),
        ("-", "22.04", "-/-"),
    ] {
        let row = linux(name, version);
        assert_eq!(os_of(&tables, LINUX, &row), expected, "{name} {version}");
        assert_eq!(os_of(&tables, WINDOWS, &row), "-/-");
    }
}

#[test]
fn a_vendor_text_matches_as_a_whole() {
    let tables = compile(&host_pack());
    for (text, expected) in [
        (Some("Dell Inc."), Some("Dell")),
        (Some("\tDELL INC. "), Some("Dell")),
        (Some("Dell Inc. Ltd"), None),
        (Some("Dell"), None),
        (Some(""), None),
        (None, None),
    ] {
        let row = hardware(text);
        let report = SelfReport::new(&tables, endpoint(), WINDOWS, None, Some(&row));
        assert_eq!(report.vendor.as_deref(), expected, "{text:?}");
    }
}

#[test]
fn a_domain_role_gives_a_windows_host_its_type_and_role_without_a_pack() {
    use DaiDeviceType::{Server, Workstation};
    let format_2 = compile(&test_pack());
    for tables in [&ClassificationTables::default(), &format_2] {
        for (domain_role, device_type, is_dc) in [
            (Some("server"), Some(Server), false),
            (Some("member_server"), Some(Server), false),
            (Some("domain_controller"), Some(Server), true),
            (Some("workstation"), Some(Workstation), false),
            (Some("member_workstation"), Some(Workstation), false),
            (Some("mainframe"), None, false),
            (Some(""), None, false),
            (None, None, false),
        ] {
            let row = DaiHostOsRow {
                domain_role: domain_role.map(ToOwned::to_owned),
                ..windows("Windows 10", "19045", "-")
            };
            let report = |family| {
                let hardware = hardware(Some("Dell Inc."));
                SelfReport::new(tables, endpoint(), family, Some(&row), Some(&hardware))
            };
            let expected = SelfReport {
                endpoint: endpoint(),
                os_family: WINDOWS,
                os_name: None,
                os_version: None,
                device_type,
                role: is_dc.then_some(DaiDeviceRole::DomainController),
                vendor: None,
            };
            assert_eq!(report(WINDOWS), expected, "{domain_role:?}");
            let expected = SelfReport {
                os_family: LINUX,
                device_type: None,
                role: None,
                ..expected
            };
            assert_eq!(report(LINUX), expected, "{domain_role:?}");
        }
    }
}

// ---- The layers ----

/// Returns [`host_pack`] with a rule for the SSDP server `host` that yields a
/// Windows 10 server of version 22H2 of Acme.
fn layered_pack() -> ClassificationPack {
    let mut pack = host_pack();
    pack.ssdp.push(PackPatternRule {
        id: "layer".to_owned(),
        pattern: "^host$".to_owned(),
        result: PackResult {
            device_type: Some(DaiDeviceType::Server),
            os_family: WINDOWS,
            os_name: Some("Windows 10".to_owned()),
            os_version: Some("22H2".to_owned()),
            vendor: Some("Acme".to_owned()),
        },
        grade: DaiConfidence::Medium,
    });
    pack
}

fn classify(
    pack: &ClassificationPack,
    seen: bool,
    set: &DaiOperatorClassification,
    report: Option<&SelfReport>,
) -> DaiDeviceClassification {
    let matcher = Matcher::new(Arc::new(compile(pack)));
    let mut inputs = matcher.inputs();
    if seen {
        inputs.add_body(&DaiObservationBody::SsdpAdvert {
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            kind: String::new(),
            usn: String::new(),
            server: "host".to_owned(),
        });
    }
    inputs.classify(set, report, 5)
}

/// Returns a value with the first letter of its origin, `-` for none.
fn short<T: fmt::Display>(field: &DaiInferredField<T>) -> String {
    assert_eq!(field.conflict.len(), 0);
    let Some(inferred) = &field.inferred else {
        return "-".to_owned();
    };
    let is_pack = inferred.origin == DaiInferenceOrigin::Pack;
    assert_eq!(field.evidence.is_empty(), !is_pack);
    let grade = match inferred.origin {
        DaiInferenceOrigin::Pack => Some(DaiConfidence::Medium),
        DaiInferenceOrigin::SelfReport => Some(DaiConfidence::High),
        _ => None,
    };
    assert_eq!(inferred.grade, grade);
    let origin = inferred.origin.to_string();
    format!("{}:{}", &origin[..1], inferred.value)
}

fn os_layers(classification: &DaiDeviceClassification) -> String {
    [
        short(&classification.os_family),
        short(&classification.os_name),
        short(&classification.os_version),
    ]
    .join(" ")
}

fn nothing_reported() -> SelfReport {
    SelfReport {
        endpoint: endpoint(),
        os_family: None,
        os_name: None,
        os_version: None,
        device_type: None,
        role: None,
        vendor: None,
    }
}

#[test]
fn each_field_is_decided_by_the_first_layer_that_has_it() {
    let pack = layered_pack();
    for bits in 0..64_u8 {
        let has = |bit: u8| bits & (1 << bit) != 0;
        let [
            set_type,
            reported_type,
            set_vendor,
            reported_vendor,
            set_family,
            seen,
        ] = [0, 1, 2, 3, 4, 5].map(has);
        let set = DaiOperatorClassification {
            device_type: set_type.then_some(DaiDeviceType::Voip),
            vendor: set_vendor.then(|| "Globex".to_owned()),
            os_family: set_family.then_some(DaiOsFamily::Bsd),
            ..DaiOperatorClassification::default()
        };
        let report = SelfReport {
            device_type: reported_type.then_some(DaiDeviceType::Workstation),
            vendor: reported_vendor.then(|| "Dell".to_owned()),
            os_family: LINUX,
            ..nothing_reported()
        };
        let layer = |set, reported, values: [&str; 3]| {
            let [set_value, reported_value, seen_value] = values;
            if set {
                format!("d:{set_value}")
            } else if reported {
                format!("s:{reported_value}")
            } else if seen {
                format!("p:{seen_value}")
            } else {
                "-".to_owned()
            }
        };
        let result = classify(&pack, seen, &set, Some(&report));
        let expected = [
            layer(set_type, reported_type, ["voip", "workstation", "server"]),
            layer(set_vendor, reported_vendor, ["Globex", "Dell", "Acme"]),
            layer(set_family, true, ["bsd", "linux", "windows"]),
        ];
        let found = [
            short(&result.device_type),
            short(&result.vendor),
            short(&result.os_family),
        ];
        assert_eq!(found, expected, "{bits:06b}");
        // Even if an operator set everything it reports.
        assert_eq!(result.self_report, Some(endpoint()));
    }
}

#[test]
fn a_reported_name_and_version_count_under_the_reported_family_and_name() {
    let pack = layered_pack();
    let report = |name: &str, version: &str| SelfReport {
        os_family: WINDOWS,
        os_name: some(name),
        os_version: some(version),
        ..nothing_reported()
    };
    let set = |family, name: &str, version: &str| DaiOperatorClassification {
        os_family: family,
        os_name: some(name),
        os_version: some(version),
        ..DaiOperatorClassification::default()
    };
    let open = set(None, "-", "-");
    let full = report("Windows 10", "21H2");
    for (set, report, seen, expected) in [
        (&open, &full, true, "s:windows s:Windows 10 s:21H2"),
        // Without a version, that of the pack counts under the same name only.
        (
            &open,
            &report("Windows 10", "-"),
            true,
            "s:windows s:Windows 10 p:22H2",
        ),
        (
            &open,
            &report("Windows 10", "-"),
            false,
            "s:windows s:Windows 10 -",
        ),
        (
            &open,
            &report("Windows Server 2012", "-"),
            true,
            "s:windows s:Windows Server 2012 -",
        ),
        (
            &open,
            &report("-", "-"),
            true,
            "s:windows p:Windows 10 p:22H2",
        ),
        // An operator's family that is another one, or the same.
        (&set(LINUX, "-", "-"), &full, true, "d:linux - -"),
        (
            &set(WINDOWS, "-", "-"),
            &full,
            true,
            "d:windows s:Windows 10 s:21H2",
        ),
        // An operator's name.
        (
            &set(WINDOWS, "Windows Server 2012", "-"),
            &full,
            true,
            "d:windows d:Windows Server 2012 -",
        ),
        (
            &set(WINDOWS, "Windows 10", "-"),
            &full,
            true,
            "d:windows d:Windows 10 s:21H2",
        ),
        (
            &set(WINDOWS, "Windows 10", "22H2"),
            &full,
            true,
            "d:windows d:Windows 10 d:22H2",
        ),
    ] {
        let result = classify(&pack, seen, set, Some(report));
        assert_eq!(os_layers(&result), expected, "{set:?} {report:?}");
    }
    // Another family than that of the pack leaves its names out.
    let linux = SelfReport {
        os_family: LINUX,
        ..nothing_reported()
    };
    let result = classify(&pack, true, &open, Some(&linux));
    assert_eq!(os_layers(&result), "s:linux - -");
    let result = classify(&pack, true, &open, None);
    assert_eq!(os_layers(&result), "p:windows p:Windows 10 p:22H2");
    assert_eq!(result.self_report, None);
}

#[test]
fn the_roles_of_a_host_and_of_the_pack_are_together() {
    use DaiDeviceRole::{DhcpServer, DnsServer, DomainController, Printer};
    let pack = host_pack();
    let matcher = Matcher::new(Arc::new(compile(&pack)));
    let roles = |ports: &[u16], set: &DaiOperatorClassification, reported: bool| {
        let mut inputs = matcher.inputs();
        for port in ports {
            inputs.add_service(*port, 6);
        }
        let report = SelfReport {
            role: reported.then_some(DomainController),
            ..nothing_reported()
        };
        let result = inputs.classify(set, Some(&report), 5);
        result
            .roles
            .into_iter()
            .map(|role| {
                let from_pack = role.origin == DaiInferenceOrigin::Pack;
                assert_eq!(role.evidence.is_empty(), !from_pack);
                (role.role, role.origin, role.grade)
            })
            .collect::<Vec<_>>()
    };
    let open = DaiOperatorClassification::default();
    let host = (
        DomainController,
        DaiInferenceOrigin::SelfReport,
        Some(DaiConfidence::High),
    );
    let dns = (
        DnsServer,
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::Medium),
    );
    let of_pack = (
        DomainController,
        DaiInferenceOrigin::Pack,
        Some(DaiConfidence::High),
    );
    let set = |role| (role, DaiInferenceOrigin::DeviceOperator, None);
    let domain = [53, 88, 389];
    assert_eq!(roles(&[53], &open, true), [host, dns]);
    assert_eq!(roles(&domain, &open, true), [host, dns]);
    assert_eq!(roles(&domain, &open, false), [of_pack, dns]);
    let removes = DaiOperatorClassification {
        remove_roles: [DomainController].into(),
        add_roles: [Printer].into(),
        ..DaiOperatorClassification::default()
    };
    assert_eq!(roles(&domain, &removes, true), [dns, set(Printer)]);
    let adds = DaiOperatorClassification {
        add_roles: [DomainController, DhcpServer].into(),
        ..DaiOperatorClassification::default()
    };
    assert_eq!(
        roles(&[53], &adds, true),
        [set(DomainController), dns, set(DhcpServer)]
    );
}

#[test]
fn normalize_rows_define_the_names_of_the_host_files() {
    let mut files = host_files();
    let text = files.get_mut(NORMALIZE).unwrap();
    *text = text.replace(r#"{"kind":"vendor","value":"Dell"}"#, "");
    let error = parse(&files).unwrap().check().unwrap_err();
    assert!(error.to_string().contains("hv-1"), "{error}");
}
