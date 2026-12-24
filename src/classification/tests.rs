//! Tests of the classification packs: their checks, their store and the
//! in-memory tables.

use std::{
    collections::{BTreeMap, HashSet},
    fmt::{Debug, Display},
    str::FromStr,
    sync::atomic::{AtomicBool, AtomicU16, Ordering},
};

use jiff::civil::date;
use regex::{Regex, RegexSet};
use serde::de::DeserializeOwned;
use tempfile::TempDir;

use super::{
    ClassificationPackState::{Applied, Discarded, Kept, Staged},
    pack::{
        DHCP, DHCP_VENDOR_CLASS, EOL, HOST_OS, HOST_VENDOR, MANIFEST, MDNS, NORMALIZE, OUI,
        PRODUCTS, ROLES, SSDP, SSH, SYN, UA_MAP, UA_REGEXES,
    },
    *,
};
use crate::{
    DaiSettingsUpdate,
    test::{DbGuard, acquire_db_permit},
};

const CUSTOMER: u32 = 7;

/// The files of the test pack, by their paths in a pack.
const FILES: [(&str, &str); 16] = [
    (
        "manifest.json",
        include_str!("../../tests/fixtures/classification_pack_v2/manifest.json"),
    ),
    (
        "changes.json",
        include_str!("../../tests/fixtures/classification_pack_v2/changes.json"),
    ),
    (
        "NOTICE",
        include_str!("../../tests/fixtures/classification_pack_v2/NOTICE"),
    ),
    (
        "oui.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/oui.jsonl"),
    ),
    (
        "dhcp.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/dhcp.jsonl"),
    ),
    (
        "dhcp_vendor_class.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/dhcp_vendor_class.jsonl"),
    ),
    (
        "mdns.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/mdns.jsonl"),
    ),
    (
        "syn.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/syn.jsonl"),
    ),
    (
        "ssh.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/ssh.jsonl"),
    ),
    (
        "ssdp.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/ssdp.jsonl"),
    ),
    (
        "ua/regexes.json",
        include_str!("../../tests/fixtures/classification_pack_v2/ua/regexes.json"),
    ),
    (
        "ua_map.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/ua_map.jsonl"),
    ),
    (
        "roles.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/roles.jsonl"),
    ),
    (
        "normalize.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/normalize.jsonl"),
    ),
    (
        "products.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/products.jsonl"),
    ),
    (
        "eol.jsonl",
        include_str!("../../tests/fixtures/classification_pack_v2/eol.jsonl"),
    ),
];

pub(super) type Files = BTreeMap<&'static str, String>;

/// A key and a value of a column family.
type Row = (Box<[u8]>, Box<[u8]>);

fn files() -> Files {
    FILES
        .into_iter()
        .map(|(path, text)| (path, text.to_owned()))
        .collect()
}

pub(super) fn parse(files: &Files) -> Result<ClassificationPack, ClassificationPackError> {
    ClassificationPack::from_files(|path| files.get(path).map(String::as_bytes))
}

pub(crate) fn test_pack() -> ClassificationPack {
    parse(&files()).unwrap()
}

/// The rows of `host_vendor.jsonl` of [`host_pack`].
const HOST_VENDOR_ROWS: &str = r#"{"id":"hv-1","match":"Dell Inc.","vendor":"Dell"}
{"id":"hv-2","match":"GLOBEX CORP","vendor":"Globex"}
"#;

/// The rows of `host_os.jsonl` of [`host_pack`].
const HOST_OS_ROWS: &str = r#"{"id":"ho-1","os_family":"windows","name":"Windows 10","build":19045,"os_name":"Windows 10","os_version":"22H2"}
{"id":"ho-2","os_family":"windows","name":"Windows 10","build":19044,"os_name":"Windows 10","os_version":"21H2"}
{"id":"ho-3","os_family":"windows","name":"Windows 10","build":19044,"editions":["Enterprise LTSC","IoT Enterprise LTSC"],"os_name":"Windows 10","os_version":"21H2 LTSC"}
{"id":"ho-4","os_family":"windows","name":"Windows 10","os_name":"Windows 10"}
{"id":"ho-5","os_family":"windows","name":"Windows Server 2012","os_name":"Windows Server 2012"}
{"id":"ho-6","os_family":"windows","name":"Windows Server 2012 R2","os_name":"Windows Server 2012 R2"}
{"id":"ho-7","os_family":"linux","name":"Ubuntu","version_parts":2,"os_name":"Ubuntu"}
{"id":"ho-8","os_family":"linux","name":"Debian GNU/Linux","version_parts":1,"os_name":"Debian"}
{"id":"ho-9","os_family":"linux","name":"Rolling Linux","os_name":"Rolling"}
"#;

/// The rows [`host_pack`] adds to `normalize.jsonl` of the test pack.
const HOST_NAMES: &str = r#"{"kind":"os_name","value":"Windows 10","family":"windows"}
{"kind":"os_version","value":"22H2","os_name":"Windows 10"}
{"kind":"os_version","value":"21H2","os_name":"Windows 10"}
{"kind":"os_version","value":"21H2 LTSC","os_name":"Windows 10"}
{"kind":"os_name","value":"Windows Server 2012","family":"windows"}
{"kind":"os_name","value":"Windows Server 2012 R2","family":"windows"}
{"kind":"os_version","value":"22.04","os_name":"Ubuntu"}
{"kind":"os_name","value":"Debian","family":"linux"}
{"kind":"os_version","value":"12","os_name":"Debian"}
{"kind":"os_name","value":"Rolling","family":"linux"}
{"kind":"os_version","value":"12","os_name":"Rolling"}
{"kind":"vendor","value":"Dell"}
"#;

/// The files of the test pack in format 3.
pub(super) fn host_files() -> Files {
    let mut files = files();
    let manifest = files[MANIFEST].replace("\"format\": 2", "\"format\": 3");
    files.insert(MANIFEST, manifest);
    files.get_mut(NORMALIZE).unwrap().push_str(HOST_NAMES);
    files.insert(HOST_VENDOR, HOST_VENDOR_ROWS.to_owned());
    files.insert(HOST_OS, HOST_OS_ROWS.to_owned());
    files
}

/// The test pack in format 3, with rows on what hosts report.
pub(crate) fn host_pack() -> ClassificationPack {
    parse(&host_files()).unwrap()
}

/// The test pack as `version`, defining the version's text as a vendor so
/// that its vocabulary is its own.
fn pack_of(version: PackVersion) -> ClassificationPack {
    let mut pack = test_pack();
    pack.manifest.version = version;
    pack.normalize.push(PackNormalizeRow {
        kind: PackNormalizeKind::Vendor,
        value: version.to_string(),
        family: None,
        os_name: None,
        display: None,
    });
    pack
}

fn v(text: &str) -> PackVersion {
    text.parse().unwrap()
}

fn at(secs: i64) -> Timestamp {
    crate::test::from_second(secs, 0)
}

struct TestStore {
    store: Option<Store>,
    db_dir: TempDir,
    backup_dir: TempDir,
    _permit: DbGuard<'static>,
}

impl std::ops::Deref for TestStore {
    type Target = Store;

    fn deref(&self) -> &Store {
        self.store.as_ref().unwrap()
    }
}

impl std::ops::DerefMut for TestStore {
    fn deref_mut(&mut self) -> &mut Store {
        self.store.as_mut().unwrap()
    }
}

impl TestStore {
    fn new() -> Self {
        let permit = acquire_db_permit();
        let db_dir = tempfile::tempdir().unwrap();
        let backup_dir = tempfile::tempdir().unwrap();
        let store = Store::new(db_dir.path(), backup_dir.path(), None).unwrap();
        Self {
            store: Some(store),
            db_dir,
            backup_dir,
            _permit: permit,
        }
    }

    fn reopen(&mut self) -> Result<()> {
        self.store = None;
        self.store = Some(Store::new(
            self.db_dir.path(),
            self.backup_dir.path(),
            None,
        )?);
        Ok(())
    }

    fn stage(&self, version: &str) -> Result<()> {
        stage(self, v(version))
    }

    fn stage_and_apply(&self, version: &str, time: i64) {
        self.stage(version).unwrap();
        self.apply_classification_pack(v(version), at(time))
            .unwrap();
    }

    fn state(&self, version: &str) -> Option<ClassificationPackState> {
        self.classification_pack(v(version))
            .unwrap()
            .map(|record| record.state)
    }

    /// Every version and its state, newest first.
    fn states(&self) -> Vec<(String, ClassificationPackState)> {
        self.classification_packs()
            .unwrap()
            .into_iter()
            .map(|record| (record.version().to_string(), record.state))
            .collect()
    }

    /// Every row of the two families.
    fn rows(&self) -> Vec<Row> {
        let f = self.classification_families();
        [f.packs, f.archives]
            .into_iter()
            .flat_map(|cf| f.db.iterator_cf(cf, IteratorMode::Start))
            .map(Result::unwrap)
            .collect()
    }

    /// Asserts that the in-memory tables are those of `version`.
    fn assert_tables(&self, version: Option<&str>) {
        assert_tables(&self.classification_tables(), version.map(v));
        assert_eq!(
            self.classification_packs()
                .unwrap()
                .iter()
                .find(|record| record.state == ClassificationPackState::Applied)
                .map(ClassificationPackRecord::version),
            version.map(v)
        );
    }

    /// Replaces the stored pack of `version` with `pack`.
    fn overwrite_pack(&self, version: &str, pack: &[u8]) {
        let f = self.classification_families();
        let row = serialize(&ArchiveRow {
            archive: b"archive",
            pack,
        })
        .unwrap();
        f.db.put_cf(f.archives, v(version).key(), row).unwrap();
    }

    /// Makes the last step of restoring a backup taken from now on fail,
    /// with the restored database open: adds a key the step that moves the
    /// DAI cursors back cannot decode.
    fn break_last_restore_step(&self) {
        let db = self.states.db();
        let cursors = db.cf_handle("dai cursors").unwrap();
        db.put_cf(cursors, b"not a cursor key", b"").unwrap();
    }
}

fn assert_tables(tables: &ClassificationTables, version: Option<PackVersion>) {
    assert_eq!(tables.version(), version);
    let rules = tables.rules.as_ref();
    assert_eq!(rules.map(|rules| rules.pack.manifest.version), version);
    assert_eq!(
        tables.vendors().last().cloned(),
        version.map(|version| version.to_string())
    );
    assert_eq!(tables.os_families().is_empty(), version.is_none());
}

fn archive_of(version: PackVersion) -> Vec<u8> {
    format!("archive {version}").into_bytes()
}

fn stage(store: &Store, version: PackVersion) -> Result<()> {
    stage_pack(store, &pack_of(version))
}

fn stage_pack(store: &Store, pack: &ClassificationPack) -> Result<()> {
    store.stage_classification_pack(&NewClassificationPack {
        pack,
        archive: &archive_of(pack.manifest.version),
        archive_sha256: [9; 32],
        origin: ClassificationPackOrigin::Fetch,
        fetched_url: Some("https://example.com/pack"),
        received_at: at(5),
    })
}

fn refusal<T: Debug>(result: Result<T>) -> ClassificationPackError {
    result.unwrap_err().downcast().unwrap()
}

#[test]
fn vocabulary_round_trips_through_its_text() {
    fn check<T>(values: &[(T, &str)])
    where
        T: Copy + Debug + Display + DeserializeOwned + FromStr + PartialEq + Serialize,
        T::Err: Debug,
    {
        for (value, text) in values {
            assert_eq!(value.to_string(), *text);
            assert_eq!(text.parse::<T>().unwrap(), *value);
            let json = serde_json::to_string(value).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<T>(&json).unwrap(), *value);
        }
        for text in ["", "Windows", "unknown"] {
            assert!(text.parse::<T>().is_err());
            assert!(serde_json::from_str::<T>(&format!("\"{text}\"")).is_err());
        }
    }

    check(&[
        (DaiDeviceType::Workstation, "workstation"),
        (DaiDeviceType::Server, "server"),
        (DaiDeviceType::Mobile, "mobile"),
        (DaiDeviceType::Printer, "printer"),
        (DaiDeviceType::Network, "network"),
        (DaiDeviceType::Iot, "iot"),
        (DaiDeviceType::Media, "media"),
        (DaiDeviceType::Voip, "voip"),
    ]);
    check(&[
        (DaiOsFamily::Windows, "windows"),
        (DaiOsFamily::Macos, "macos"),
        (DaiOsFamily::Ios, "ios"),
        (DaiOsFamily::Android, "android"),
        (DaiOsFamily::Linux, "linux"),
        (DaiOsFamily::Bsd, "bsd"),
        (DaiOsFamily::Chromeos, "chromeos"),
        (DaiOsFamily::Embedded, "embedded"),
    ]);
    check(&[
        (DaiDeviceRole::DomainController, "domain_controller"),
        (DaiDeviceRole::DnsServer, "dns_server"),
        (DaiDeviceRole::DhcpServer, "dhcp_server"),
        (DaiDeviceRole::Printer, "printer"),
        (DaiDeviceRole::IotCandidate, "iot_candidate"),
        (DaiDeviceRole::SharedIpOwner, "shared_ip_owner"),
    ]);
    let grades = [
        (DaiConfidence::Low, "low"),
        (DaiConfidence::Medium, "medium"),
        (DaiConfidence::High, "high"),
    ];
    check(&grades);
    assert!(grades.is_sorted_by(|a, b| a.0 < b.0));
    check(&[
        (DaiInferenceOrigin::Pack, "pack"),
        (DaiInferenceOrigin::DeviceOperator, "device_operator"),
        (
            DaiInferenceOrigin::FingerprintOperator,
            "fingerprint_operator",
        ),
        (DaiInferenceOrigin::SelfReport, "self_report"),
    ]);
    let kinds = [
        (DaiInputKind::Oui, "oui"),
        (DaiInputKind::Dhcp, "dhcp"),
        (DaiInputKind::DhcpVendorClass, "dhcp_vendor_class"),
        (DaiInputKind::Mdns, "mdns"),
        (DaiInputKind::Syn, "syn"),
        (DaiInputKind::Ssdp, "ssdp"),
        (DaiInputKind::UserAgent, "user_agent"),
        (DaiInputKind::SshBanner, "ssh_banner"),
        (DaiInputKind::Service, "service"),
        (DaiInputKind::DhcpServer, "dhcp_server"),
        (DaiInputKind::Role, "role"),
    ];
    check(&kinds);
    assert!(kinds.is_sorted_by(|a, b| a.0 < b.0));
}

#[test]
fn pack_version_text_and_order() {
    for (text, date, number) in [
        ("20261218.1", 20_261_218, 1),
        ("20261218.0", 20_261_218, 0),
        ("20240229.65535", 20_240_229, u16::MAX),
        ("00010203.4", 10_203, 4),
    ] {
        let version = v(text);
        assert_eq!((version.date(), version.number()), (date, number));
        assert_eq!(version, PackVersion::new(date, number).unwrap());
        assert_eq!(version.to_string(), text);
        let json = serde_json::to_string(&version).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<PackVersion>(&json).unwrap(), version);
    }
    for text in [
        "",
        "20261218",
        "20261218.",
        ".1",
        "20261218.01",
        "20261218.+1",
        "+2026121.1",
        "20261218.65536",
        "20261218.1.1",
        "20261218.1 ",
        "2026121.1",
        "020261218.1",
        "20261301.1",
        "20250229.1",
    ] {
        assert!(text.parse::<PackVersion>().is_err(), "{text}");
    }
    assert!(PackVersion::new(20_261_200, 1).is_err());
    assert!(PackVersion::new(u32::MAX, 1).is_err());

    // Ascending, as versions and as the keys they are stored under.
    let ascending = ["20251231.300", "20261218.9", "20261218.10", "20261219.1"].map(v);
    assert!(ascending.is_sorted_by(|a, b| a < b));
    assert!(ascending.is_sorted_by(|a, b| a.key() < b.key()));
}

#[test]
fn full_pack_passes_the_checks_and_reads_back_equal() {
    let test = TestStore::new();
    let pack = test_pack();
    assert_eq!(pack.oui.len(), 3);
    assert_eq!(pack.roles.len(), 4);
    assert_eq!(pack.ssh[1].result, None);
    // An absent `os_minor` and an empty one are different.
    let versions: Vec<_> = pack
        .ua_map
        .iter()
        .map(|rule| (rule.os_major.as_deref(), rule.os_minor.as_deref()))
        .collect();
    assert_eq!(
        versions,
        [
            (None, None),
            (None, None),
            (Some("8"), Some("")),
            (Some("8"), Some("1")),
            (Some("24"), None),
        ]
    );
    assert_eq!(
        pack.eol[1],
        PackEolRow {
            id: "eol-2".to_owned(),
            os_name: "Android".to_owned(),
            os_version: None,
            eol: date(2025, 3, 31),
        }
    );
    assert_eq!(pack.manifest.sources[1].files, None);
    for (file, rows) in [
        ("dhcp", pack.dhcp.len()),
        ("dhcp_vendor_class", pack.dhcp_vendor_class.len()),
        ("mdns", pack.mdns.len()),
        ("syn", pack.syn.len()),
        ("ssh", pack.ssh.len()),
        ("ssdp", pack.ssdp.len()),
        ("ua_map", pack.ua_map.len()),
        ("normalize", pack.normalize.len()),
        ("products", pack.products.len()),
        ("eol", pack.eol.len()),
    ] {
        assert!(rows > 0, "{file}");
    }
    pack.check().unwrap();
    stage_pack(&test, &pack).unwrap();

    let version = v("20261218.1");
    let stored: ClassificationPack = test
        .classification_families()
        .archive_row(version, |row| Ok(serde_json::from_slice(row.pack)?))
        .unwrap()
        .unwrap();
    assert_eq!(stored, pack);
    assert_eq!(
        test.classification_pack(version).unwrap().unwrap(),
        ClassificationPackRecord {
            manifest: pack.manifest.clone(),
            received_at: at(5),
            origin: ClassificationPackOrigin::Fetch,
            fetched_url: Some("https://example.com/pack".to_owned()),
            archive_sha256: [9; 32],
            state: ClassificationPackState::Staged,
            preview: ClassificationPackPreview::default(),
            applied_at: None,
            kept_at: None,
        }
    );
    assert_eq!(
        test.classification_pack_notes(version).unwrap().unwrap(),
        ClassificationPackNotes {
            changes: pack.changes,
            notice: pack.notice,
        }
    );
    assert_eq!(
        test.classification_pack_archive(version).unwrap().unwrap(),
        archive_of(version)
    );
}

#[test]
fn pack_with_empty_rule_files_passes() {
    let mut files = files();
    for (path, text) in &mut files {
        if !["manifest.json", "changes.json", "normalize.jsonl"].contains(path) {
            text.clear();
        }
    }
    files.insert(
        "ua/regexes.json",
        r#"{"user_agent_parsers":[],"os_parsers":[],"device_parsers":[]}"#.to_owned(),
    );
    let pack = parse(&files).unwrap();
    pack.check().unwrap();
    let tables = ClassificationTables::compile(pack).unwrap();
    for name in ["Android", "Ubuntu", ""] {
        assert_eq!(tables.os_eol(name, None), None);
        assert_eq!(tables.os_eol(name, Some("14")), None);
    }
}

#[test]
fn from_files_asks_for_every_file_and_no_other() {
    let files = files();
    let mut asked = HashSet::new();
    ClassificationPack::from_files(|path| {
        asked.insert(path.to_owned());
        files.get(path).map(String::as_bytes)
    })
    .unwrap();
    assert_eq!(asked, files.keys().map(|path| (*path).to_owned()).collect());

    for missing in files.keys() {
        let mut files = files.clone();
        files.remove(missing);
        let error = parse(&files).unwrap_err();
        assert!(
            matches!(&error, ClassificationPackError::InvalidPack { file, .. } if file == missing),
            "{error}"
        );
    }
}

/// Stages the test pack with `from` in `file` replaced by `to`, and asserts
/// that it is refused, naming the file and `subject` with a reason
/// containing `reason`, and that nothing is stored.
fn assert_refused(
    store: &TestStore,
    (file, from, to): (&'static str, &str, &str),
    subject: Option<&str>,
    reason: &str,
) {
    let mut files = files();
    let text = files.get_mut(file).unwrap();
    assert!(text.contains(from), "{file} does not contain {from}");
    *text = text.replacen(from, to, 1);
    let error = parse(&files)
        .map_err(anyhow::Error::from)
        .and_then(|pack| stage_pack(store, &pack))
        .unwrap_err();
    let message = error.to_string();
    let ClassificationPackError::InvalidPack {
        file: named,
        subject: found,
        reason: given,
    } = error.downcast().unwrap()
    else {
        panic!("{message}");
    };
    assert_eq!((named, found.as_deref()), (file, subject), "{message}");
    assert!(given.contains(reason), "{message}");
    assert!(message.contains(file), "{message}");
    assert!(message.contains(subject.unwrap_or(file)), "{message}");
    assert_eq!(store.rows(), Vec::<Row>::new());
}

#[test]
fn pack_outside_the_vocabulary_or_the_ranges_is_refused() {
    let test = TestStore::new();
    for (edit, subject, reason) in [
        // A value outside the vocabulary or the range of its column.
        (
            (OUI, r#""grade":"low""#, r#""grade":"sure""#),
            "oui-1",
            "line 1: unknown variant `sure`",
        ),
        (
            (
                DHCP,
                r#""device_type":"workstation""#,
                r#""device_type":"pc""#,
            ),
            "dhcp-1",
            "unknown variant `pc`",
        ),
        (
            (SYN, r#""os_family":"linux""#, r#""os_family":"plan9""#),
            "syn-1",
            "unknown variant `plan9`",
        ),
        (
            (ROLES, r#""role":"dns_server""#, r#""role":"mail""#),
            "role-2",
            "line 2: unknown variant `mail`",
        ),
        (
            (ROLES, r#""proto":"tcp""#, r#""proto":"sctp""#),
            "role-1",
            "unknown variant `sctp`",
        ),
        (
            (UA_MAP, r#""field":"os""#, r#""field":"browser""#),
            "ua-1",
            "unknown variant `browser`",
        ),
        ((OUI, r#""bits":24"#, r#""bits":32"#), "oui-1", "bits is 32"),
        ((OUI, "00005e1ab", "00005e1a"), "oui-3", "9 lowercase"),
        ((OUI, "00005e1ab", "00005E1AB"), "oui-3", "9 lowercase"),
        ((OUI, "00005e1ab", "00005g1ab"), "oui-3", "9 lowercase"),
        (
            (DHCP, r#""ip_ttl":128"#, r#""ip_ttl":127"#),
            "dhcp-1",
            "127",
        ),
        ((DHCP, "[1,3]", "[1,256]"), "dhcp-2", "256"),
        ((SYN, r#""ttl":64"#, r#""ttl":63"#), "syn-1", "ttl is 63"),
        (
            (SSH, r#""version_group":1"#, r#""version_group":2"#),
            "ssh-1",
            "version_group is 2",
        ),
        (
            (NORMALIZE, r#""kind":"vendor""#, r#""kind":"maker""#),
            "Acme",
            "unknown variant `maker`",
        ),
        // An unknown column of a rule row, at any depth.
        (
            (SYN, r#""df":true"#, r#""df":true,"ecn":true"#),
            "syn-1",
            "unknown field `ecn`",
        ),
        (
            (
                SSDP,
                r#""vendor":"Globex""#,
                r#""vendor":"Globex","model":"X""#,
            ),
            "ssdp-1",
            "unknown field `model`",
        ),
        (
            (ROLES, r#""port":88"#, r#""port":88,"tls":true"#),
            "role-1",
            "unknown field `tls`",
        ),
        // A required column that is missing.
        ((OUI, r#""vendor":"Acme","#, ""), "oui-1", "missing field"),
        (
            (ROLES, r#""role":"printer","#, ""),
            "role-4",
            "missing field",
        ),
    ] {
        assert_refused(&test, edit, Some(subject), reason);
    }
    assert_refused(
        &test,
        (MANIFEST, "20261218.1", "20261232.1"),
        None,
        "20261232.1",
    );
    assert_refused(
        &test,
        (OUI, r#"{"id":"oui-1","#, r#"{id:"oui-1","#),
        None,
        "line 1",
    );
}

#[test]
fn every_rule_file_refuses_an_unknown_column() {
    let test = TestStore::new();
    for (file, id) in [
        (OUI, "oui-1"),
        (DHCP, "dhcp-1"),
        (DHCP_VENDOR_CLASS, "vendor-class-1"),
        (MDNS, "mdns-1"),
        (SYN, "syn-1"),
        (SSH, "ssh-1"),
        (SSDP, "ssdp-1"),
        (UA_MAP, "ua-1"),
        (ROLES, "role-1"),
    ] {
        assert_refused(
            &test,
            (file, r#""grade":"#, r#""hostname":"x","grade":"#),
            Some(id),
            "unknown field `hostname`",
        );
    }

    assert_refused(
        &test,
        (EOL, r#""eol":"#, r#""hostname":"x","eol":"#),
        Some("eol-1"),
        "unknown field `hostname`",
    );

    // `ua-parser` reads the rows of these lists, and ignores such a column.
    for (regex, subject, list) in [
        (
            r#""(Firefox)/(\\d+)\\.(\\d+)""#,
            r"(Firefox)/(\d+)\.(\d+)",
            "user_agent_parsers",
        ),
        (r#""(Ubuntu)""#, "(Ubuntu)", "os_parsers"),
        (
            r#""; (AcmePhone) Build""#,
            "; (AcmePhone) Build",
            "device_parsers",
        ),
    ] {
        assert_refused(
            &test,
            (UA_REGEXES, regex, &format!(r#"{regex}, "hostname": "x""#)),
            Some(subject),
            &format!("unknown field `hostname` in {list}"),
        );
    }
    // A column of another list is unknown too.
    assert_refused(
        &test,
        (
            UA_REGEXES,
            r#""(Ubuntu)""#,
            r#""(Ubuntu)", "regex_flag": "i""#,
        ),
        Some("(Ubuntu)"),
        "unknown field `regex_flag` in os_parsers",
    );
}

#[test]
fn every_column_of_the_ua_parsers_is_taken() {
    let mut pack = test_pack();
    pack.ua_regexes = serde_json::json!({
        "user_agent_parsers": [{
            "regex": "(a)",
            "family_replacement": "b",
            "v1_replacement": "1",
            "v2_replacement": "2",
            "v3_replacement": "3",
            "v4_replacement": "4",
        }],
        "os_parsers": [{
            "regex": "(a)",
            "os_replacement": "b",
            "os_v1_replacement": "1",
            "os_v2_replacement": "2",
            "os_v3_replacement": "3",
            "os_v4_replacement": "4",
        }],
        "device_parsers": [{
            "regex": "(a)",
            "regex_flag": "i",
            "device_replacement": "b",
            "brand_replacement": "c",
            "model_replacement": "d",
        }],
    });
    pack.check().unwrap();
}

#[test]
fn every_file_with_results_refuses_an_empty_one() {
    let test = TestStore::new();
    for (file, id, result) in [
        (
            DHCP,
            "dhcp-1",
            r#"{"device_type":"workstation","os_family":"windows"}"#,
        ),
        (
            DHCP_VENDOR_CLASS,
            "vendor-class-1",
            r#"{"device_type":"mobile","os_family":"android","os_name":"Android","os_version":"14"}"#,
        ),
        (MDNS, "mdns-1", r#"{"device_type":"printer"}"#),
        (SYN, "syn-1", r#"{"os_family":"linux"}"#),
        (SSH, "ssh-3", r#"{"device_type":"network","vendor":"Acme"}"#),
        (
            SSDP,
            "ssdp-1",
            r#"{"device_type":"media","vendor":"Globex"}"#,
        ),
        (
            UA_MAP,
            "ua-1",
            r#"{"os_family":"windows","os_name":"Windows"}"#,
        ),
    ] {
        assert_refused(
            &test,
            (file, result, "{}"),
            Some(id),
            "the result has no value",
        );
    }

    // The product of an SSH rule is what it yields.
    let mut pack = test_pack();
    pack.ssh[1].result = Some(PackResult::default());
    pack.check().unwrap();
}

#[test]
#[allow(clippy::too_many_lines)] // one entry per check
fn pack_breaking_a_rule_check_is_refused() {
    let test = TestStore::new();
    for (edit, subject, reason) in [
        // Ids are unique, within a file and across files.
        ((OUI, "oui-2", "oui-1"), "oui-1", OUI),
        ((ROLES, "role-3", "syn-2"), "syn-2", SYN),
        // Every rule yields something.
        (
            (SSH, r#""product":"dropbear","#, ""),
            "ssh-2",
            "neither result nor product",
        ),
        // The conditions of mDNS, SSH and role rules.
        (
            (MDNS, r#""service":"_ipp._tcp","#, ""),
            "mdns-1",
            "neither service nor txt_key",
        ),
        (
            (MDNS, r#""pattern":"^Acme Cam","#, ""),
            "mdns-2",
            "txt_key without pattern",
        ),
        (
            (SSH, r#""product":"openssh","#, ""),
            "ssh-1",
            "version_group without product",
        ),
        (
            (ROLES, r#""dhcp_server":true,"#, ""),
            "role-3",
            "no condition",
        ),
        (
            (ROLES, r#""dhcp_server":true,"#, r#""all_services":[],"#),
            "role-3",
            "no condition",
        ),
        (
            (
                ROLES,
                r#""role":"dhcp_server""#,
                r#""role":"shared_ip_owner""#,
            ),
            "role-3",
            "shared_ip_owner",
        ),
        // Every regex compiles.
        (
            (DHCP, r"^MSFT 5\\.0$", r"^MSFT 5\\.0("),
            "dhcp-1",
            "regex parse error",
        ),
        (
            (DHCP_VENDOR_CLASS, "^android-dhcp-14", "["),
            "vendor-class-1",
            "regex parse error",
        ),
        (
            (MDNS, "^Acme Cam", "(?=Acme)"),
            "mdns-2",
            "regex parse error",
        ),
        ((SSH, "^dropbear", "*"), "ssh-2", "regex parse error"),
        (
            (SSDP, "(?i)globex tv", "a**("),
            "ssdp-1",
            "regex parse error",
        ),
        ((ROLES, "(?i)print", "(?z)"), "role-4", "regex parse error"),
        (
            (UA_REGEXES, r"(Ubuntu)", "(Ubuntu"),
            "(Ubuntu",
            "SyntaxError",
        ),
        (
            (
                UA_REGEXES,
                r#""regex": "(Firefox)/(\\d+)\\.(\\d+)""#,
                r#""regex": "Firefox", "family_replacement": "$1""#,
            ),
            "Firefox",
            "MissingGroup",
        ),
    ] {
        assert_refused(&test, edit, Some(subject), reason);
    }
    assert_refused(
        &test,
        (UA_REGEXES, r#""device_parsers""#, r#""devices""#),
        None,
        "device_parsers",
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one entry per check
fn pack_breaking_a_normalize_check_is_refused() {
    let test = TestStore::new();
    for (edit, subject, reason) in [
        // The columns and the rows `normalize.jsonl` needs.
        (
            (
                NORMALIZE,
                r#""value":"bsd","display":"BSD""#,
                r#""value":"bsd""#,
            ),
            "bsd",
            "no display",
        ),
        (
            (
                NORMALIZE,
                r#""value":"Ubuntu","family":"linux""#,
                r#""value":"Ubuntu""#,
            ),
            "Ubuntu",
            "no family",
        ),
        (
            (
                NORMALIZE,
                r#""value":"15","os_name":"Android""#,
                r#""value":"15""#,
            ),
            "15",
            "no os_name",
        ),
        (
            (
                NORMALIZE,
                "{\"kind\":\"os_family\",\"value\":\"ios\",\"display\":\"iOS\"}\n",
                "",
            ),
            "ios",
            "no row",
        ),
        (
            (NORMALIZE, r#""value":"macos""#, r#""value":"windows""#),
            "windows",
            "more than one row",
        ),
        (
            (NORMALIZE, r#""value":"macos""#, r#""value":"plan9""#),
            "plan9",
            "not an OS family",
        ),
        (
            (NORMALIZE, r#""value":"Windows","#, r#""value":"Ubuntu","#),
            "Ubuntu",
            "different families",
        ),
        // Every value yielded is defined.
        (
            (OUI, r#""vendor":"Acme""#, r#""vendor":"Initech""#),
            "oui-1",
            "vendor \"Initech\" has no row",
        ),
        (
            (SSDP, r#""vendor":"Globex""#, r#""vendor":"Initech""#),
            "ssdp-1",
            "vendor \"Initech\" has no row",
        ),
        (
            (
                UA_MAP,
                r#""os_name":"Windows""#,
                r#""os_name":"Windows 12""#,
            ),
            "ua-1",
            "OS name \"Windows 12\" has no row",
        ),
        (
            (SSH, r#""product":"dropbear""#, r#""product":"dropbear-x""#),
            "ssh-2",
            "product \"dropbear-x\" has no row",
        ),
        (
            (PRODUCTS, r#""product":"openssh""#, r#""product":"ssh""#),
            "OpenSSH",
            "product \"ssh\" has no row",
        ),
        (
            (SSH, r#""os_family":"linux""#, r#""os_family":"bsd""#),
            "ssh-1",
            "whose family is linux",
        ),
        (
            (DHCP_VENDOR_CLASS, r#""os_name":"Android","#, ""),
            "vendor-class-1",
            "no OS name",
        ),
        // 24.04 is a version, but of another OS.
        (
            (
                DHCP_VENDOR_CLASS,
                r#""os_version":"14""#,
                r#""os_version":"24.04""#,
            ),
            "vendor-class-1",
            "no row under OS name \"Android\"",
        ),
    ] {
        assert_refused(&test, edit, Some(subject), reason);
    }
}

#[test]
fn a_ua_map_row_with_a_misplaced_or_empty_os_version_is_refused() {
    let test = TestStore::new();
    let device = r#""family":"AcmePhone""#;
    let with = |column: &str| format!("{device},{column}");
    for (from, to, subject, reason) in [
        (
            r#""os_major":"24""#,
            r#""os_major":"""#,
            "ua-5",
            "os_major is empty",
        ),
        (
            r#""os_major":"8","os_minor":"""#,
            r#""os_major":"","os_minor":"""#,
            "ua-3",
            "os_major is empty",
        ),
        (
            r#""os_major":"8","os_minor":"1""#,
            r#""os_minor":"1""#,
            "ua-4",
            "os_minor without os_major",
        ),
        (
            r#""os_major":"8","os_minor":"""#,
            r#""os_minor":"""#,
            "ua-3",
            "os_minor without os_major",
        ),
        (
            device,
            &with(r#""os_major":"1""#),
            "ua-2",
            "a field other than os",
        ),
        (
            device,
            &with(r#""os_minor":"""#),
            "ua-2",
            "a field other than os",
        ),
        (
            device,
            &with(r#""os_major":"1","os_minor":"2""#),
            "ua-2",
            "a field other than os",
        ),
        (
            r#""os_major":"24""#,
            r#""os_major":24"#,
            "ua-5",
            "line 5: invalid type",
        ),
    ] {
        assert_refused(&test, (UA_MAP, from, to), Some(subject), reason);
    }
}

#[test]
fn pack_breaking_an_eol_check_is_refused() {
    let test = TestStore::new();
    for (from, to, subject, reason) in [
        // An id is used once, in the file and in the pack.
        ("eol-2", "eol-1", "eol-1", EOL),
        ("eol-2", "oui-1", "oui-1", OUI),
        ("eol-2", "dhcp-1", "dhcp-1", DHCP),
        (
            "eol-2",
            "vendor-class-1",
            "vendor-class-1",
            DHCP_VENDOR_CLASS,
        ),
        ("eol-2", "mdns-1", "mdns-1", MDNS),
        ("eol-2", "syn-1", "syn-1", SYN),
        ("eol-2", "ssh-1", "ssh-1", SSH),
        ("eol-2", "ssdp-1", "ssdp-1", SSDP),
        ("eol-2", "ua-1", "ua-1", UA_MAP),
        ("eol-2", "role-1", "role-1", ROLES),
        // The name and the version are defined, the version under the name.
        (
            r#""os_name":"Windows 8.1""#,
            r#""os_name":"Debian""#,
            "eol-3",
            "OS name \"Debian\" has no row",
        ),
        (
            r#""os_version":"6.3""#,
            r#""os_version":"26.04""#,
            "eol-3",
            "no row under OS name \"Windows 8.1\"",
        ),
        (
            r#""os_version":"6.3""#,
            r#""os_version":"14""#,
            "eol-3",
            "no row under OS name \"Windows 8.1\"",
        ),
        // A name and a version, or a name alone, has one row.
        (
            r#""id":"eol-2","#,
            r#""id":"eol-2","os_version":"14","#,
            "eol-2",
            "the same os_name and os_version",
        ),
        (
            r#""os_version":"14","#,
            "",
            "eol-2",
            "the same os_name and os_version",
        ),
        // Every column but the version is required.
        (
            r#""os_name":"Windows 8.1","#,
            "",
            "eol-3",
            "line 3: missing field `os_name`",
        ),
        (
            r#","eol":"2025-03-31""#,
            "",
            "eol-2",
            "line 2: missing field `eol`",
        ),
        (r#""2025-03-31""#, "null", "eol-2", "invalid type"),
    ] {
        assert_refused(&test, (EOL, from, to), Some(subject), reason);
    }
    assert_refused(
        &test,
        (EOL, r#""id":"eol-2","#, ""),
        None,
        "line 2: missing field `id`",
    );
}

#[test]
fn an_eol_that_is_not_a_plain_calendar_date_is_refused() {
    let test = TestStore::new();
    for text in [
        "",
        "2025-02-30",
        "2025-02-29",
        "2025-13-01",
        "2025-02-03T00:00:00",
        "2025-02-03 00:00:00",
        "2025-02-03T00:00:00Z",
        "2025-02-03[UTC]",
        "20250203",
        "2025-2-3",
        "2025-02",
        "2025-W06-1",
        " 2025-02-03",
        "2025-02-03 ",
        "+002025-02-03",
        "-002025-02-03",
    ] {
        assert_refused(
            &test,
            (EOL, "2025-03-31", text),
            Some("eol-2"),
            "line 2: \"",
        );
    }

    let mut pack = test_pack();
    // It would be stored as a text that does not parse.
    pack.eol[1].eol = date(-1, 12, 31);
    let ClassificationPackError::InvalidPack { file, subject, .. } =
        refusal(stage_pack(&test, &pack))
    else {
        panic!("the pack is refused as invalid");
    };
    assert_eq!((file, subject.as_deref()), (EOL, Some("eol-2")));
    for (year, month, day) in [(0, 1, 1), (2024, 2, 29), (9999, 12, 31)] {
        pack.eol[1].eol = date(year, month, day);
        pack.check().unwrap();
        let json = serde_json::to_vec(&pack).unwrap();
        assert_eq!(
            serde_json::from_slice::<ClassificationPack>(&json).unwrap(),
            pack
        );
    }
}

#[test]
fn another_format_is_its_own_refusal() {
    let test = TestStore::new();
    for format in [0, 1, 4] {
        let refused = ClassificationPackError::UnsupportedFormat { format };
        // Whatever the rest of the pack looks like.
        for manifest in [
            format!(r#"{{"format":{format}}}"#),
            files()[MANIFEST].replace("\"format\": 2", &format!("\"format\": {format}")),
        ] {
            let files = Files::from([(MANIFEST, manifest)]);
            assert_eq!(parse(&files).unwrap_err(), refused);
        }
        let mut pack = test_pack();
        pack.manifest.format = format;
        pack.oui[0].bits = 1;
        assert_eq!(refusal(stage_pack(&test, &pack)), refused);
    }
    assert_eq!(test.rows(), Vec::<Row>::new());
}

#[test]
fn packs_of_format_3_ask_for_two_more_files_which_may_be_empty() {
    let files = host_files();
    let mut asked = HashSet::new();
    ClassificationPack::from_files(|path| {
        asked.insert(path.to_owned());
        files.get(path).map(String::as_bytes)
    })
    .unwrap();
    assert_eq!(asked, files.keys().map(|path| (*path).to_owned()).collect());
    for file in [HOST_VENDOR, HOST_OS] {
        let mut files = files.clone();
        files.insert(file, String::new());
        parse(&files).unwrap().check().unwrap();
        files.remove(file);
        let error = parse(&files).unwrap_err();
        assert!(
            matches!(&error, ClassificationPackError::InvalidPack { file: named, .. } if *named == file),
            "{error}"
        );
    }
}

#[test]
fn packs_of_both_formats_are_stored_applied_and_rolled_back_to() {
    let mut test = TestStore::new();
    let stored = |test: &TestStore, version: &str| -> ClassificationPack {
        test.classification_families()
            .archive_row(v(version), |row| Ok(serde_json::from_slice(row.pack)?))
            .unwrap()
            .unwrap()
    };
    let has_rows = |test: &TestStore| {
        let tables = test.classification_tables();
        let pack = &tables.rules.as_ref().unwrap().pack;
        !pack.host_os.is_empty() && !pack.host_vendor.is_empty()
    };
    let old = test_pack();
    assert_eq!(old.manifest.format, 2);
    assert_eq!((&old.host_vendor[..], &old.host_os[..]), (&[][..], &[][..]));
    stage_pack(&test, &old).unwrap();
    // As the previous release stored it: without the two fields.
    let mut json = serde_json::to_value(&old).unwrap();
    for field in ["host_vendor", "host_os"] {
        assert!(json.as_object_mut().unwrap().remove(field).is_some());
    }
    test.overwrite_pack("20261218.1", &serde_json::to_vec(&json).unwrap());
    test.apply_classification_pack(v("20261218.1"), at(10))
        .unwrap();
    test.reopen().unwrap();
    assert_eq!(test.state("20261218.1"), Some(Applied));
    assert_eq!(stored(&test, "20261218.1"), old);
    assert!(!has_rows(&test));

    let mut new = host_pack();
    new.manifest.version = v("20261219.1");
    assert_eq!((new.host_vendor.len(), new.host_os.len()), (2, 9));
    stage_pack(&test, &new).unwrap();
    test.apply_classification_pack(v("20261219.1"), at(20))
        .unwrap();
    test.reopen().unwrap();
    assert_eq!(stored(&test, "20261219.1"), new);
    assert!(has_rows(&test));

    test.apply_classification_pack(v("20261218.1"), at(30))
        .unwrap();
    assert_eq!(test.state("20261219.1"), Some(Kept));
    assert!(!has_rows(&test));
}

#[test]
fn regexes_are_not_combined() {
    let mut pack = test_pack();
    let patterns: Vec<String> = (0..6).map(|i| format!(r"^{i}\w{{60}}$")).collect();
    assert!(patterns.iter().all(|pattern| Regex::new(pattern).is_ok()));
    assert!(RegexSet::new(&patterns).is_err());
    for (i, pattern) in patterns.into_iter().enumerate() {
        pack.ssdp.push(PackPatternRule {
            id: format!("large-{i}"),
            pattern,
            ..pack.ssdp[0].clone()
        });
    }
    pack.check().unwrap();
}

fn states(expected: &[(&str, ClassificationPackState)]) -> Vec<(String, ClassificationPackState)> {
    expected
        .iter()
        .map(|(version, state)| ((*version).to_owned(), *state))
        .collect()
}

/// Asserts that a discarded version has a record and nothing else.
fn assert_discarded(test: &TestStore, version: &str) {
    assert_eq!(test.state(version), Some(Discarded));
    let version = v(version);
    assert_eq!(test.classification_pack_notes(version).unwrap(), None);
    assert_eq!(test.classification_pack_archive(version).unwrap(), None);
    let f = test.classification_families();
    assert_eq!(f.db.get_cf(f.archives, version.key()).unwrap(), None);
}

fn assert_stored(test: &TestStore, version: &str) {
    let version = v(version);
    assert!(test.classification_pack_notes(version).unwrap().is_some());
    assert_eq!(
        test.classification_pack_archive(version).unwrap(),
        Some(archive_of(version))
    );
}

#[test]
fn versions_move_between_the_states() {
    let test = TestStore::new();
    test.stage("20261201.1").unwrap();
    test.stage("20261202.1").unwrap();
    assert_eq!(
        test.states(),
        states(&[("20261202.1", Staged), ("20261201.1", Discarded)])
    );
    assert_discarded(&test, "20261201.1");
    assert_stored(&test, "20261202.1");
    test.assert_tables(None);

    test.apply_classification_pack(v("20261202.1"), at(10))
        .unwrap();
    test.assert_tables(Some("20261202.1"));
    let record = test.classification_pack(v("20261202.1")).unwrap().unwrap();
    assert_eq!((record.applied_at, record.kept_at), (Some(at(10)), None));

    test.stage_and_apply("20261203.1", 20);
    let record = test.classification_pack(v("20261202.1")).unwrap().unwrap();
    assert_eq!(
        (record.state, record.applied_at, record.kept_at),
        (Kept, Some(at(10)), Some(at(20)))
    );
    test.stage_and_apply("20261204.1", 30);
    assert_eq!(
        test.states(),
        states(&[
            ("20261204.1", Applied),
            ("20261203.1", Kept),
            ("20261202.1", Kept),
            ("20261201.1", Discarded),
        ])
    );
    test.assert_tables(Some("20261204.1"));

    // Rolling back without a staged version swaps the two.
    test.apply_classification_pack(v("20261202.1"), at(40))
        .unwrap();
    assert_eq!(
        test.states(),
        states(&[
            ("20261204.1", Kept),
            ("20261203.1", Kept),
            ("20261202.1", Applied),
            ("20261201.1", Discarded),
        ])
    );
    test.assert_tables(Some("20261202.1"));
    let record = test.classification_pack(v("20261202.1")).unwrap().unwrap();
    assert_eq!(record.applied_at, Some(at(40)));

    // Rolling back with a staged version leaves it staged.
    test.stage("20261205.1").unwrap();
    test.apply_classification_pack(v("20261204.1"), at(50))
        .unwrap();
    assert_eq!(
        test.states(),
        states(&[
            ("20261205.1", Staged),
            ("20261204.1", Applied),
            ("20261203.1", Kept),
            ("20261202.1", Kept),
            ("20261201.1", Discarded),
        ])
    );
    test.assert_tables(Some("20261204.1"));

    // The third kept version discards the one kept the earliest: 1203, kept
    // at 30, though 1202, kept at 50, is older.
    test.apply_classification_pack(v("20261205.1"), at(60))
        .unwrap();
    assert_eq!(
        test.states(),
        states(&[
            ("20261205.1", Applied),
            ("20261204.1", Kept),
            ("20261203.1", Discarded),
            ("20261202.1", Kept),
            ("20261201.1", Discarded),
        ])
    );
    assert_discarded(&test, "20261203.1");
    for version in ["20261205.1", "20261204.1", "20261202.1"] {
        assert_stored(&test, version);
    }
}

#[test]
fn versions_kept_at_the_same_time_are_discarded_oldest_first() {
    let test = TestStore::new();
    for version in ["20261201.9", "20261201.10", "20261201.11"] {
        test.stage_and_apply(version, 10);
    }
    test.stage_and_apply("20261201.12", 10);
    assert_eq!(
        test.states(),
        states(&[
            ("20261201.12", Applied),
            ("20261201.11", Kept),
            ("20261201.10", Kept),
            ("20261201.9", Discarded),
        ])
    );
}

#[test]
fn discard_takes_staged_and_kept_versions_only() {
    let test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    test.stage_and_apply("20261202.1", 20);
    test.stage("20261203.1").unwrap();
    let tables = test.classification_tables();

    for version in ["20261203.1", "20261201.1"] {
        test.discard_classification_pack(v(version)).unwrap();
        assert_discarded(&test, version);
    }
    let rows = test.rows();
    for (version, state) in [
        ("20261202.1", Applied),
        ("20261203.1", Discarded),
        ("20261201.1", Discarded),
    ] {
        let version = v(version);
        let expected = ClassificationPackError::InvalidState { version, state };
        assert_eq!(refusal(test.discard_classification_pack(version)), expected);
        assert_eq!(
            refusal(test.apply_classification_pack(version, at(30))),
            expected
        );
    }
    let version = v("20261204.1");
    let expected = ClassificationPackError::UnknownVersion { version };
    assert_eq!(refusal(test.discard_classification_pack(version)), expected);
    assert_eq!(
        refusal(test.apply_classification_pack(version, at(30))),
        expected
    );
    assert_eq!(
        refusal(test.set_classification_pack_preview(
            version,
            None,
            &ClassificationPackPreview::default()
        )),
        expected
    );
    assert_eq!(test.classification_pack(version).unwrap(), None);
    assert_eq!(test.classification_pack_notes(version).unwrap(), None);
    assert_eq!(test.classification_pack_archive(version).unwrap(), None);
    assert_eq!(test.rows(), rows);
    assert!(Arc::ptr_eq(&tables, &test.classification_tables()));
}

#[test]
fn staging_refuses_present_and_older_versions() {
    let test = TestStore::new();
    let not_newer =
        |version, applied: Option<&str>, staged: Option<&str>| ClassificationPackError::NotNewer {
            version: v(version),
            applied: applied.map(v),
            staged: staged.map(v),
        };

    // Against the staged version alone.
    test.stage("20261210.2").unwrap();
    let rows = test.rows();
    assert_eq!(
        refusal(test.stage("20261210.1")),
        not_newer("20261210.1", None, Some("20261210.2"))
    );
    assert_eq!(test.rows(), rows);

    // Against the applied version alone.
    test.apply_classification_pack(v("20261210.2"), at(10))
        .unwrap();
    assert_eq!(
        refusal(test.stage("20261210.1")),
        not_newer("20261210.1", Some("20261210.2"), None)
    );

    // Against both: between them, and older than both.
    test.stage("20261214.1").unwrap();
    for version in ["20261212.1", "20261209.1"] {
        assert_eq!(
            refusal(test.stage(version)),
            not_newer(version, Some("20261210.2"), Some("20261214.1"))
        );
    }

    // Staged before, rolled back after: newer than the applied, not than
    // the staged version, and the other way around.
    test.stage_and_apply("20261215.1", 20);
    test.stage("20261216.1").unwrap();
    test.apply_classification_pack(v("20261210.2"), at(30))
        .unwrap();
    test.discard_classification_pack(v("20261216.1")).unwrap();
    test.stage("20261217.1").unwrap();

    let rows = test.rows();
    for (version, state) in [
        ("20261217.1", Staged),
        ("20261216.1", Discarded),
        ("20261215.1", Kept),
        ("20261214.1", Discarded),
        ("20261210.2", Applied),
    ] {
        assert_eq!(test.state(version), Some(state));
        let error = test.stage(version).unwrap_err();
        assert!(error.to_string().contains(version), "{error}");
        assert_eq!(
            refusal::<()>(Err(error)),
            ClassificationPackError::AlreadyPresent {
                version: v(version)
            }
        );
    }
    assert_eq!(test.rows(), rows);
    assert_eq!(
        not_newer("20261210.1", None, Some("20261210.2")).to_string(),
        "classification pack 20261210.1 is not newer than the applied version (none) and the \
         staged version (20261210.2)"
    );
}

fn preview(devices: u64, finished: bool) -> ClassificationPackPreview {
    ClassificationPackPreview {
        changed_devices: BTreeMap::from([(1, devices), (CUSTOMER, 2)]),
        finished,
    }
}

#[test]
fn preview_is_stored_for_the_applied_version_and_reset_by_an_apply() {
    let test = TestStore::new();
    let stored = |version| {
        test.classification_pack(v(version))
            .unwrap()
            .unwrap()
            .preview
    };
    let set = |version, against: Option<&str>, preview: &ClassificationPackPreview| {
        test.set_classification_pack_preview(v(version), against.map(v), preview)
    };
    let stale = |computed_against: Option<&str>, applied: Option<&str>| {
        ClassificationPackError::StalePreview {
            version: v("20261202.1"),
            computed_against: computed_against.map(v),
            applied: applied.map(v),
        }
    };

    // With no applied version.
    test.stage("20261201.1").unwrap();
    set("20261201.1", None, &preview(3, true)).unwrap();
    assert_eq!(stored("20261201.1"), preview(3, true));
    test.apply_classification_pack(v("20261201.1"), at(10))
        .unwrap();

    test.stage("20261202.1").unwrap();
    assert_eq!(stored("20261202.1"), ClassificationPackPreview::default());
    set("20261202.1", Some("20261201.1"), &preview(1, false)).unwrap();
    assert_eq!(stored("20261202.1"), preview(1, false));
    set("20261202.1", Some("20261201.1"), &preview(5, true)).unwrap();
    assert_eq!(stored("20261202.1"), preview(5, true));

    for against in [None, Some("20261202.1")] {
        assert_eq!(
            refusal(set("20261202.1", against, &preview(9, true))),
            stale(against, Some("20261201.1"))
        );
    }
    assert_eq!(stored("20261202.1"), preview(5, true));

    // Applying another version resets it, whether the version applied is
    // newer or older.
    test.apply_classification_pack(v("20261202.1"), at(20))
        .unwrap();
    test.stage("20261203.1").unwrap();
    set("20261203.1", Some("20261202.1"), &preview(4, true)).unwrap();
    test.apply_classification_pack(v("20261201.1"), at(30))
        .unwrap();
    assert_eq!(test.state("20261203.1"), Some(Staged));
    assert_eq!(stored("20261203.1"), ClassificationPackPreview::default());
    assert_eq!(
        refusal(set("20261203.1", Some("20261202.1"), &preview(4, true))),
        ClassificationPackError::StalePreview {
            version: v("20261203.1"),
            computed_against: Some(v("20261202.1")),
            applied: Some(v("20261201.1")),
        }
    );
    assert_eq!(stored("20261203.1"), ClassificationPackPreview::default());

    // Only a staged version takes one.
    test.discard_classification_pack(v("20261203.1")).unwrap();
    for (version, state) in [
        ("20261203.1", Discarded),
        ("20261202.1", Kept),
        ("20261201.1", Applied),
    ] {
        assert_eq!(
            refusal(set(version, Some("20261201.1"), &preview(4, true))),
            ClassificationPackError::InvalidState {
                version: v(version),
                state
            }
        );
    }
}

#[test]
fn tables_hold_the_vocabulary_and_the_compiled_rules() {
    let test = TestStore::new();
    let empty = test.classification_tables();
    assert_eq!(empty.version(), None);
    assert_eq!(empty.os_families(), []);
    assert_eq!(empty.os_names(), []);
    assert_eq!(empty.vendors(), Vec::<String>::new());
    assert_eq!(empty.products(), []);

    stage_pack(&test, &test_pack()).unwrap();
    test.apply_classification_pack(v("20261218.1"), at(10))
        .unwrap();
    let tables = test.classification_tables();
    assert_eq!(tables.version(), Some(v("20261218.1")));
    assert_eq!(tables.os_families().len(), 8);
    assert_eq!(
        tables.os_families()[1],
        ClassificationOsFamily {
            family: DaiOsFamily::Macos,
            display: "macOS".to_owned(),
        }
    );
    let os_name = |name: &str, family, versions: &[&str]| ClassificationOsName {
        name: name.to_owned(),
        family,
        versions: versions.iter().map(|text| (*text).to_owned()).collect(),
    };
    assert_eq!(
        tables.os_names(),
        [
            os_name("Windows", DaiOsFamily::Windows, &[]),
            os_name("Windows 8", DaiOsFamily::Windows, &[]),
            os_name("Windows 8.1", DaiOsFamily::Windows, &["6.3"]),
            os_name("Android", DaiOsFamily::Android, &["14", "15"]),
            os_name("Ubuntu", DaiOsFamily::Linux, &["24.04"]),
        ]
    );
    assert_eq!(tables.vendors(), ["Acme", "Globex"]);
    assert_eq!(
        tables.products(),
        [
            ClassificationProduct {
                name: "openssh".to_owned(),
                display: Some("OpenSSH".to_owned()),
            },
            ClassificationProduct {
                name: "dropbear".to_owned(),
                display: None,
            },
        ]
    );

    // Each regex is at the index of its rule.
    let rules = tables.rules.as_ref().unwrap();
    let matches = |regexes: &[Option<Regex>], text: &str| -> Vec<Option<bool>> {
        regexes
            .iter()
            .map(|regex| regex.as_ref().map(|regex| regex.is_match(text)))
            .collect()
    };
    let regexes = &rules.regexes;
    assert_eq!(rules.pack, test_pack());
    assert_eq!(
        matches(&regexes.dhcp_class_id, "MSFT 5.0"),
        [Some(true), None]
    );
    assert_eq!(
        matches(&regexes.dhcp_vendor_class, "android-dhcp-14"),
        [Some(true)]
    );
    assert_eq!(matches(&regexes.mdns, "Acme Cam 3"), [None, Some(true)]);
    assert_eq!(
        matches(&regexes.ssh, "dropbear_2022.83"),
        [Some(false), Some(true), Some(false)]
    );
    assert_eq!(matches(&regexes.ssdp, "GLOBEX TV"), [Some(true)]);
    assert_eq!(
        matches(&regexes.role_dhcp_vendor_class, "Printer"),
        [None, None, None, Some(true)]
    );
    let (agent, os, device) = regexes
        .user_agent
        .extract("Mozilla/5.0 (Windows NT 10.0; acmephone build) Firefox/140.0");
    assert_eq!(agent.unwrap().family, "Firefox");
    assert_eq!(os.unwrap().os, "Windows");
    assert_eq!(device.unwrap().brand.unwrap(), "Acme");
}

/// Returns the id and the version of the row the lookup finds.
fn eol_of<'t>(
    tables: &'t ClassificationTables,
    os_name: &str,
    os_version: Option<&str>,
) -> Option<(&'t str, Option<&'t str>)> {
    tables
        .os_eol(os_name, os_version)
        .map(|row| (row.id.as_str(), row.os_version.as_deref()))
}

#[test]
fn the_eol_lookup_prefers_the_version_and_falls_back_to_the_name() {
    let tables = ClassificationTables::compile(test_pack()).unwrap();
    for (os_name, os_version, found) in [
        // A name with a row of a version and one of every version.
        ("Android", Some("14"), Some(("eol-1", Some("14")))),
        ("Android", Some("15"), Some(("eol-2", None))),
        ("Android", Some("no such version"), Some(("eol-2", None))),
        ("Android", Some(""), Some(("eol-2", None))),
        ("Android", None, Some(("eol-2", None))),
        // A name with a row of a version only.
        ("Windows 8.1", Some("6.3"), Some(("eol-3", Some("6.3")))),
        ("Windows 8.1", Some("6.2"), None),
        ("Windows 8.1", None, None),
        // A name with a row of every version only.
        ("Windows 8", Some("6.2"), Some(("eol-4", None))),
        ("Windows 8", None, Some(("eol-4", None))),
        // Names without a row.
        ("Windows", None, None),
        ("Ubuntu", Some("24.04"), None),
        ("android", Some("14"), None),
        ("", None, None),
    ] {
        assert_eq!(
            eol_of(&tables, os_name, os_version),
            found,
            "{os_name} {os_version:?}"
        );
    }
    let row = tables.os_eol("Android", Some("14")).unwrap();
    assert_eq!(row.eol, date(2027, 3, 31));
}

#[test]
fn the_eol_lookup_answers_from_the_applied_pack() {
    let mut test = TestStore::new();
    let found = |test: &TestStore| {
        test.classification_tables()
            .os_eol("Android", Some("14"))
            .map(|row| (row.id.clone(), row.eol))
    };
    assert_eq!(found(&test), None);

    let first = Some(("eol-1".to_owned(), date(2027, 3, 31)));
    test.stage("20261201.1").unwrap();
    assert_eq!(found(&test), None);
    test.apply_classification_pack(v("20261201.1"), at(10))
        .unwrap();
    assert_eq!(found(&test), first);

    // The second pack has another date for the version, the third no row.
    let mut second = pack_of(v("20261202.1"));
    second.eol[0].eol = date(2028, 1, 2);
    stage_pack(&test, &second).unwrap();
    assert_eq!(found(&test), first);
    test.apply_classification_pack(v("20261202.1"), at(20))
        .unwrap();
    assert_eq!(found(&test), Some(("eol-1".to_owned(), date(2028, 1, 2))));

    let mut third = pack_of(v("20261203.1"));
    third.eol.clear();
    stage_pack(&test, &third).unwrap();
    test.apply_classification_pack(v("20261203.1"), at(30))
        .unwrap();
    assert_eq!(found(&test), None);

    // A rollback, which a store opened again keeps.
    test.apply_classification_pack(v("20261201.1"), at(40))
        .unwrap();
    assert_eq!(found(&test), first);
    test.reopen().unwrap();
    assert_eq!(found(&test), first);
}

/// A pack of format 1 has no content of `eol.jsonl`, which is not the same
/// as an empty one.
#[test]
fn a_stored_pack_without_eol_rows_is_an_error() {
    let mut test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    let mut pack = serde_json::to_value(pack_of(v("20261201.1"))).unwrap();
    pack.as_object_mut().unwrap().remove("eol").unwrap();
    test.overwrite_pack("20261201.1", &serde_json::to_vec(&pack).unwrap());
    let error = test.reopen().unwrap_err();
    assert!(
        format!("{error:#}").contains("missing field `eol`"),
        "{error:#}"
    );
}

#[test]
fn a_reader_keeps_its_tables_across_an_apply() {
    let test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    let held = test.classification_tables();
    test.stage_and_apply("20261202.1", 20);
    assert_tables(&held, Some(v("20261201.1")));
    test.assert_tables(Some("20261202.1"));

    // A pack is compiled under the writer lock, which a reader never takes.
    let _compiling = test.classification.lock();
    assert_tables(&test.classification_tables(), Some(v("20261202.1")));
}

#[test]
fn tables_follow_the_applied_version_of_an_opened_and_a_restored_store() {
    let mut test = TestStore::new();
    test.stage("20261201.1").unwrap();
    test.reopen().unwrap();
    test.assert_tables(None);
    test.backup(true, 5).unwrap();

    test.apply_classification_pack(v("20261201.1"), at(10))
        .unwrap();
    test.reopen().unwrap();
    test.assert_tables(Some("20261201.1"));
    test.backup(true, 5).unwrap();

    test.stage_and_apply("20261202.1", 20);
    test.reopen().unwrap();
    test.assert_tables(Some("20261202.1"));

    test.restore_from_latest_backup().unwrap();
    test.assert_tables(Some("20261201.1"));
    test.restore_from_backup(1).unwrap();
    test.assert_tables(None);
    assert_eq!(test.state("20261201.1"), Some(Staged));
    test.restore_from_backup(2).unwrap();
    test.assert_tables(Some("20261201.1"));

    // A refused restore changes nothing.
    let held = test.classification_tables();
    test.restore_from_backup(9).unwrap_err();
    assert!(Arc::ptr_eq(&held, &test.classification_tables()));
}

/// A restore that fails after the restored database is open leaves the
/// tables of that database and not those of the replaced one.
#[test]
fn tables_follow_a_restored_store_whose_last_restore_step_fails() {
    let mut test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    test.break_last_restore_step();
    test.backup(true, 5).unwrap();

    test.stage_and_apply("20261202.1", 20);
    test.restore_from_backup(1).unwrap_err();
    test.assert_tables(Some("20261201.1"));
}

/// A backup that lacks a version lets it be staged again with other
/// content, so two databases can hold different packs of one version. The
/// tables are those of the restored one, even if its last step fails.
#[test]
fn tables_follow_a_restored_store_with_other_content_of_the_same_version() {
    for unusable in [false, true] {
        let version = v("20261201.1");
        let first = pack_of(version);
        let mut second = pack_of(version);
        second.ssdp[0].pattern = "another pattern".to_owned();
        assert_ne!(first, second);

        let mut test = TestStore::new();
        test.backup(true, 5).unwrap();
        stage_pack(&test, &first).unwrap();
        test.apply_classification_pack(version, at(10)).unwrap();
        if unusable {
            test.overwrite_pack("20261201.1", b"not a pack");
        }
        test.break_last_restore_step();
        test.backup(true, 5).unwrap();

        test.restore_from_backup(1).unwrap();
        stage_pack(&test, &second).unwrap();
        test.apply_classification_pack(version, at(20)).unwrap();
        let pack = |test: &TestStore| {
            let tables = test.classification_tables();
            tables.rules.as_ref().map(|rules| rules.pack.clone())
        };
        assert_eq!(pack(&test), Some(second));

        let error = test.restore_from_backup(2).unwrap_err();
        // The error is that of the restore step, not of the pack.
        assert!(!format!("{error:#}").contains("20261201.1"), "{error:#}");
        assert_eq!(test.state("20261201.1"), Some(Applied));
        assert_eq!(pack(&test), (!unusable).then_some(first));
        assert_eq!(
            test.classification_tables().version(),
            (!unusable).then_some(version)
        );
    }
}

#[test]
fn an_apply_that_fails_changes_nothing() {
    let test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    let mut uncompilable = pack_of(v("20261202.1"));
    uncompilable.ssdp[0].pattern = "(".to_owned();
    for pack in [
        b"not a pack".to_vec(),
        serde_json::to_vec(&uncompilable).unwrap(),
    ] {
        if test.state("20261202.1").is_none() {
            test.stage("20261202.1").unwrap();
        }
        test.overwrite_pack("20261202.1", &pack);
        let rows = test.rows();
        let tables = test.classification_tables();
        let error = test
            .apply_classification_pack(v("20261202.1"), at(20))
            .unwrap_err();
        assert!(error.to_string().contains("20261202.1"), "{error}");
        assert_eq!(test.rows(), rows);
        assert!(Arc::ptr_eq(&tables, &test.classification_tables()));
    }
}

#[test]
fn opening_or_restoring_a_store_whose_applied_pack_is_unusable_fails() {
    for latest in [false, true] {
        let mut test = TestStore::new();
        test.stage_and_apply("20261201.1", 10);
        test.stage_and_apply("20261202.1", 20);
        let mut uncompilable = pack_of(v("20261202.1"));
        uncompilable.ssdp[0].pattern = "(".to_owned();
        test.overwrite_pack("20261202.1", &serde_json::to_vec(&uncompilable).unwrap());
        test.backup(true, 5).unwrap();
        test.apply_classification_pack(v("20261201.1"), at(30))
            .unwrap();
        test.assert_tables(Some("20261201.1"));

        let error = if latest {
            test.restore_from_latest_backup()
        } else {
            test.restore_from_backup(1)
        }
        .unwrap_err();
        assert!(format!("{error:#}").contains("20261202.1"), "{error:#}");
        // The restored store is open, without the tables it cannot compile.
        assert_eq!(test.state("20261202.1"), Some(Applied));
        assert_tables(&test.classification_tables(), None);

        let error = test.reopen().unwrap_err();
        assert!(format!("{error:#}").contains("20261202.1"), "{error:#}");
    }
}

#[test]
fn a_rollback_recovers_a_restored_store_whose_applied_pack_is_unusable() {
    let mut test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    test.stage_and_apply("20261202.1", 20);
    test.overwrite_pack("20261202.1", b"not a pack");
    test.backup(true, 5).unwrap();
    test.restore_from_backup(1).unwrap_err();

    test.apply_classification_pack(v("20261201.1"), at(30))
        .unwrap();
    test.assert_tables(Some("20261201.1"));
    test.reopen().unwrap();
    test.assert_tables(Some("20261201.1"));
}

#[test]
fn concurrent_operations_keep_the_limits_of_the_states() {
    const STAGERS: usize = 3;
    const APPLIERS: usize = 3;
    const STAGES: u16 = 8;

    /// Asserts that `records` hold no more versions in a state than it
    /// takes.
    fn check(records: &[ClassificationPackRecord]) {
        let count = |state| records.iter().filter(|r| r.state == state).count();
        assert!(count(Staged) <= 1);
        assert!(count(Applied) <= 1);
        assert!(count(Kept) <= MAX_KEPT);
    }

    /// Passes over the refusals that another thread being first explains.
    fn allow_race(result: Result<()>) {
        if let Err(error) = result {
            let error: ClassificationPackError = error.downcast().unwrap();
            assert!(
                matches!(
                    error,
                    ClassificationPackError::NotNewer { .. }
                        | ClassificationPackError::InvalidState { .. }
                ),
                "{error}"
            );
        }
    }

    let test = TestStore::new();
    let store: &Store = &test;
    let number = AtomicU16::new(1);
    let staging = AtomicBool::new(true);
    std::thread::scope(|scope| {
        let stagers: Vec<_> = (0..STAGERS)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..STAGES {
                        let number = number.fetch_add(1, Ordering::Relaxed);
                        allow_race(stage(store, PackVersion::new(20_261_218, number).unwrap()));
                    }
                })
            })
            .collect();
        for applier in 0..APPLIERS {
            let staging = &staging;
            scope.spawn(move || {
                let mut time = 0;
                loop {
                    let last = !staging.load(Ordering::Relaxed);
                    let records = store.classification_packs().unwrap();
                    check(&records);
                    // One of the appliers rolls back.
                    let state = if applier == 0 { Kept } else { Staged };
                    if let Some(record) = records.iter().find(|r| r.state == state) {
                        time += 1;
                        allow_race(store.apply_classification_pack(record.version(), at(time)));
                    }
                    let tables = store.classification_tables();
                    assert_tables(&tables, tables.version());
                    if last {
                        break;
                    }
                }
            });
        }
        for stager in stagers {
            stager.join().unwrap();
        }
        staging.store(false, Ordering::Relaxed);
    });

    let records = store.classification_packs().unwrap();
    check(&records);
    let applied = version_in(&records, Applied);
    assert!(applied.is_some());
    assert_tables(&store.classification_tables(), applied);
    for record in &records {
        assert_eq!(
            store
                .classification_pack_archive(record.version())
                .unwrap()
                .is_some(),
            record.state != Discarded
        );
    }
}

#[test]
fn customer_operations_change_neither_the_packs_nor_the_tables() {
    let test = TestStore::new();
    test.stage_and_apply("20261201.1", 10);
    test.stage("20261202.1").unwrap();
    test.set_classification_pack_preview(v("20261202.1"), Some(v("20261201.1")), &preview(3, true))
        .unwrap();
    let rows = test.rows();
    let tables = test.classification_tables();

    for (revision, enabled) in [(0, true), (1, false), (2, true)] {
        test.set_dai_settings(
            CUSTOMER,
            revision,
            &DaiSettingsUpdate {
                device_account_identification: enabled,
                observation_kinds: Vec::new(),
                inactivity_multiplier: 2,
                no_lease_inactivity_secs: 1,
                evidence_aging_secs: 1,
                kerberos_preauth_realms: Vec::new(),
                coverage_alert_percent: None,
                history_retention_days: None,
                host_kinds: None,
            },
        )
        .unwrap();
        assert_eq!(test.rows(), rows);
        assert!(Arc::ptr_eq(&tables, &test.classification_tables()));
    }
    test.delete_dai_customer(CUSTOMER, &[]).unwrap();
    assert_eq!(test.rows(), rows);
    assert!(Arc::ptr_eq(&tables, &test.classification_tables()));
}
