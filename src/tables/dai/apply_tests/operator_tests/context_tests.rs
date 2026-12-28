//! Tests of the operator context of the devices: its rules, its two edits,
//! and what an import, a merge, a split and the reads do with it.

use super::super::radius_tests::radius;
use super::*;
use crate::{
    DAI_CONTEXT_EDIT_MAX_DEVICES, DAI_DEVICE_MAX_TAGS, DAI_OWNER_MAX_CHARS, DAI_TAG_MAX_CHARS,
    DaiBulkContextEdit, DaiCriticality, DaiDeviceContextEdit, DaiDeviceFilter, DaiDeviceTag,
    DaiMergeValue, DaiPageDirection, DaiPageRequest,
    DaiValueChange::{self, Clear, Keep, Set},
};

/// A character of three bytes.
const WIDE: &str = "가";

fn texts(tags: &[&str]) -> Vec<String> {
    tags.iter().map(ToString::to_string).collect()
}

fn text(value: &str) -> DaiValueChange<String> {
    Set(value.to_string())
}

/// Returns the tags `t<from>` to `t<to - 1>`, in order.
fn numbered(from: usize, to: usize) -> Vec<String> {
    (from..to).map(|n| format!("t{n:02}")).collect()
}

/// Returns the edit that sets `tags` and leaves the rest.
fn tags(tags: &[&str]) -> DaiDeviceContextEdit {
    DaiDeviceContextEdit {
        tags: Set(texts(tags)),
        ..DaiDeviceContextEdit::default()
    }
}

fn owner(value: &str) -> DaiDeviceContextEdit {
    DaiDeviceContextEdit {
        owner: text(value),
        ..DaiDeviceContextEdit::default()
    }
}

/// Returns an edit that sets all four values.
fn full(tag: &str, owner: &str, criticality: DaiCriticality, memo: &str) -> DaiDeviceContextEdit {
    DaiDeviceContextEdit {
        tags: Set(texts(&[tag])),
        owner: text(owner),
        criticality: Set(criticality),
        memo: text(memo),
    }
}

/// The four values of a row.
type Context = (Vec<String>, Option<String>, Option<DaiCriticality>, String);

fn context_of(row: &DeviceRow) -> Context {
    (
        row.tags.clone(),
        row.owner.clone(),
        row.criticality,
        row.memo.clone(),
    )
}

/// The context [`full`] sets.
fn values(tag: &str, owner: &str, criticality: DaiCriticality, memo: &str) -> Context {
    (
        texts(&[tag]),
        Some(owner.to_string()),
        Some(criticality),
        memo.to_string(),
    )
}

fn no_context() -> Context {
    (Vec::new(), None, None, String::new())
}

/// Returns the (path, before, after) of the fields of an entry.
fn fields(entry: &ChangeEntry) -> Vec<(&str, &str, &str)> {
    entry
        .fields
        .iter()
        .map(|field| {
            assert_eq!(field.op, ChangeOp::Set);
            (&*field.path, &*field.before, &*field.after)
        })
        .collect()
}

impl Fixture {
    /// Imports a device of the asset id `asset` with MAC `n`.
    fn imported(&self, asset: &str, n: u8) -> Uuid {
        device_of(&self.import(row(asset, &[n])))
    }

    /// Returns `count` devices, at most 4, each observed once and holding
    /// only a MAC, numbered from 1.
    fn seen_devices(&self, count: u8) -> Vec<Uuid> {
        const ADDRS: [&str; 4] = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"];
        (1..=count)
            .zip(ADDRS)
            .map(|(n, addr)| {
                self.applied(A, &long(m(0), addr, n));
                self.owner(n)
            })
            .collect()
    }

    fn edit(&self, device: Uuid, version: u64, edit: &DaiDeviceContextEdit) -> anyhow::Result<u64> {
        self.dai()
            .set_device_context(CUSTOMER, device, version, edit, &NOW)
    }

    /// Makes `edit` to `device` at its stored version.
    fn edit_now(&self, device: Uuid, edit: &DaiDeviceContextEdit) -> anyhow::Result<u64> {
        self.edit(device, self.device(device).version, edit)
    }

    fn bulk(&self, devices: &[Uuid], edit: &DaiBulkContextEdit) -> anyhow::Result<()> {
        self.dai()
            .edit_device_contexts(CUSTOMER, devices, edit, &NOW)
    }

    fn merge_choosing(
        &self,
        survivor: Uuid,
        others: &[Uuid],
        choices: &DaiDeviceContextEdit,
    ) -> anyhow::Result<Uuid> {
        self.dai()
            .merge_devices(CUSTOMER, survivor, others, choices, &NOW)
    }

    fn context(&self, device: Uuid) -> Context {
        context_of(&self.device(device))
    }

    /// Runs `refused`, and returns its refusal after checking that nothing
    /// was written to any table.
    fn unchanged<T: std::fmt::Debug>(
        &self,
        refused: impl FnOnce() -> anyhow::Result<T>,
    ) -> DaiDeviceError {
        let before = self.db().latest_sequence_number();
        let error = refusal(refused());
        assert_eq!(self.db().latest_sequence_number(), before, "{error}");
        error
    }

    /// Returns the devices `filter` lists, with their number checked.
    fn listed(&self, filter: &DaiDeviceFilter) -> BTreeSet<Uuid> {
        let page = DaiPageRequest {
            from: None,
            direction: DaiPageDirection::Forward,
            limit: 100,
        };
        let page = self
            .store
            .dai_devices(CUSTOMER, filter, &page, NOW)
            .unwrap();
        assert_eq!(page.total, page.rows.len());
        page.rows.iter().map(|row| row.device).collect()
    }

    fn tag_list(&self) -> Vec<(String, usize)> {
        self.store
            .dai_device_tags(CUSTOMER)
            .unwrap()
            .into_iter()
            .map(|DaiDeviceTag { tag, devices }| (tag, devices))
            .collect()
    }
}

// ---- Values ----

#[test]
fn whitespace_blank_values_and_case_are_treated_as_one_rule() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    // Trimmed first, blank ones ignored, and the first spelling kept.
    f.edit_now(
        device,
        &tags(&[
            "  Web ",
            "",
            " \t",
            "web",
            "WEB",
            "\u{3000}ÄRGER\u{3000}",
            "ärger",
            "a b",
        ]),
    )
    .unwrap();
    assert_eq!(f.device(device).tags, ["a b", "Web", "ÄRGER"]);
    // The same set in another order is no change.
    let version = f.device(device).version;
    assert_eq!(
        f.edit_now(device, &tags(&["ÄRGER", "a b", "Web"])).unwrap(),
        version
    );
    // A whole set takes the new spelling.
    f.edit_now(device, &tags(&["wEb"])).unwrap();
    assert_eq!(f.device(device).tags, ["wEb"]);
    f.edit_now(device, &tags(&[" ", ""])).unwrap();
    assert_eq!(f.device(device).tags, texts(&[]));

    f.edit_now(device, &owner("  Kim Lee\n")).unwrap();
    assert_eq!(f.device(device).owner.as_deref(), Some("Kim Lee"));
    f.edit_now(device, &owner(" \u{3000}")).unwrap();
    assert_eq!(f.device(device).owner, None);

    // The memo is taken as given.
    let memo = DaiDeviceContextEdit {
        memo: text("  rack 3 "),
        ..DaiDeviceContextEdit::default()
    };
    f.edit_now(device, &memo).unwrap();
    assert_eq!(f.device(device).memo, "  rack 3 ");
}

#[test]
fn tags_are_compared_by_unicode_case_folding_everywhere() {
    let f = setup();
    let seen = f.seen_devices(3);
    let (first, second, third) = (seen[0], seen[1], seen[2]);
    let bulk = |add: &[&str], remove: &[&str]| DaiBulkContextEdit {
        add_tags: texts(add),
        remove_tags: texts(remove),
        ..DaiBulkContextEdit::default()
    };
    let selected = |tag: &str| {
        f.listed(&DaiDeviceFilter {
            tags: Some(texts(&[tag])),
            ..DaiDeviceFilter::default()
        })
    };

    // Within one set: the forms of sigma, alone and at the end of a word, and
    // the sharp s. The dotless i is a letter of its own.
    f.edit_now(
        first,
        &tags(&[
            "Σ", "ς", "σ", "ΟΔΟΣ", "οδος", "οδοσ", "Straße", "STRASSE", "STRAẞE", "ı", "I", "i",
        ]),
    )
    .unwrap();
    assert_eq!(f.device(first).tags, ["I", "Straße", "ı", "ΟΔΟΣ", "Σ"]);

    // Both added and removed.
    for (add, remove) in [("Σ", "ς"), ("ς", "Σ"), ("ς", "σ"), ("ß", "SS")] {
        assert_eq!(
            f.unchanged(|| f.bulk(&[first], &bulk(&[add], &[remove]))),
            DaiDeviceError::TagAddedAndRemoved,
            "{add} {remove}"
        );
    }
    // Added to and removed from the stored ones.
    let version = f.device(first).version;
    f.bulk(&[first], &bulk(&["ς", "strasse"], &[])).unwrap();
    assert_eq!(f.device(first).version, version);
    f.bulk(&[first], &bulk(&[], &["οδοσ", "strasse", "i"]))
        .unwrap();
    assert_eq!(f.device(first).tags, ["ı", "Σ"]);

    // The filter and the tag list.
    f.edit_now(second, &tags(&["ς"])).unwrap();
    f.edit_now(third, &tags(&["ς", "i"])).unwrap();
    for tag in ["Σ", "ς", "σ"] {
        assert_eq!(selected(tag), BTreeSet::from([first, second, third]));
    }
    assert_eq!(selected("I"), BTreeSet::from([third]));
    let expected = [("i", 1), ("ı", 1), ("ς", 3)].map(|(tag, count)| (tag.to_string(), count));
    assert_eq!(f.tag_list(), expected);

    // The union of a merge.
    f.merge(first, &[second, third]).unwrap();
    assert_eq!(f.device(first).tags, ["i", "ı", "Σ"]);
}

#[test]
fn an_edit_takes_each_limit_and_refuses_one_above() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let long_tag = |chars: usize| tags(&[&format!("  {}  ", WIDE.repeat(chars))]);
    let long_owner = |chars: usize| owner(&format!("  {}  ", WIDE.repeat(chars)));
    let many = |count: usize| DaiDeviceContextEdit {
        // The blank and the repeated tag do not count.
        tags: Set(numbered(0, count)
            .into_iter()
            .chain(texts(&[" ", "T00"]))
            .collect()),
        ..DaiDeviceContextEdit::default()
    };

    f.edit_now(device, &long_tag(DAI_TAG_MAX_CHARS)).unwrap();
    assert_eq!(f.device(device).tags, [WIDE.repeat(64)]);
    assert_eq!(
        f.unchanged(|| f.edit_now(device, &long_tag(DAI_TAG_MAX_CHARS + 1))),
        DaiDeviceError::TagTooLong { length: 65 }
    );
    f.edit_now(device, &long_owner(DAI_OWNER_MAX_CHARS))
        .unwrap();
    assert_eq!(f.device(device).owner, Some(WIDE.repeat(128)));
    assert_eq!(
        f.unchanged(|| f.edit_now(device, &long_owner(DAI_OWNER_MAX_CHARS + 1))),
        DaiDeviceError::OwnerTooLong { length: 129 }
    );
    f.edit_now(device, &many(DAI_DEVICE_MAX_TAGS)).unwrap();
    assert_eq!(f.device(device).tags, numbered(0, 20));
    assert_eq!(
        f.unchanged(|| f.edit_now(device, &many(DAI_DEVICE_MAX_TAGS + 1))),
        DaiDeviceError::TooManyTags { count: 21 }
    );
}

#[test]
fn no_error_holds_a_text() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let other = f.imported("asset-2", 2);
    let secret = "alice".repeat(40);
    let bulk = |add: &str, remove: &str| DaiBulkContextEdit {
        add_tags: texts(&[add]),
        remove_tags: texts(&[remove]),
        ..DaiBulkContextEdit::default()
    };
    f.edit_now(device, &full("a", "alice", DaiCriticality::Low, "alice"))
        .unwrap();
    f.split(other, &[mac_id(2)]).unwrap();
    let plain = f.owner(2);
    f.edit_now(plain, &full("a", "alice b", DaiCriticality::Low, "alice b"))
        .unwrap();
    let errors = [
        f.unchanged(|| f.edit_now(device, &tags(&[&secret]))),
        f.unchanged(|| f.edit_now(device, &owner(&secret))),
        f.unchanged(|| f.bulk(&[device], &bulk("alice", "ALICE"))),
        f.unchanged(|| f.bulk(&[device], &bulk(&secret, ""))),
        f.unchanged(|| f.merge(device, &[plain])),
    ];
    for error in errors {
        assert!(!format!("{error} {error:?}").contains("alice"), "{error}");
    }
    for row in [
        DaiImportRow {
            tags: Some(vec![secret.clone()]),
            ..row("asset-1", &[1])
        },
        DaiImportRow {
            owner: Some(secret.clone()),
            ..row("asset-1", &[1])
        },
    ] {
        let outcome = f.import(row);
        assert!(matches!(outcome, DaiImportOutcome::Error(_)));
        assert!(!format!("{outcome:?}").contains("alice"));
    }
}

// ---- One device ----

#[test]
fn an_edit_leaves_clears_and_sets_each_value_in_one_entry() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let set = DaiDeviceContextEdit {
        tags: Set(texts(&["web", "DMZ"])),
        ..full("", "Kim", DaiCriticality::Critical, "rack \"3\"")
    };
    // All four at once: one version and one entry.
    assert_eq!(f.edit(device, 1, &set).unwrap(), 2);
    let stored = f.device(device);
    assert_eq!(
        context_of(&stored),
        (
            texts(&["DMZ", "web"]),
            Some("Kim".to_string()),
            Some(DaiCriticality::Critical),
            "rack \"3\"".to_string()
        )
    );
    let (version, entry) = f.changes(device).pop().unwrap();
    assert_eq!(
        (version, entry.kind, entry.source, entry.time),
        (2, ChangeKind::Changed, ChangeSource::Operator, NOW)
    );
    assert_eq!(
        fields(&entry),
        [
            ("tags", "null", r#"["DMZ","web"]"#),
            ("owner", "null", r#""Kim""#),
            ("criticality", "null", r#""critical""#),
            ("memo", "null", r#""rack \"3\"""#),
        ]
    );

    // The same values, or none, write nothing.
    let sequence = f.db().latest_sequence_number();
    assert_eq!(f.edit(device, 2, &set).unwrap(), 2);
    assert_eq!(
        f.edit(device, 2, &DaiDeviceContextEdit::default()).unwrap(),
        2
    );
    assert_eq!(f.db().latest_sequence_number(), sequence);

    // Each value alone: cleared, the others left.
    let clears = [
        (
            DaiDeviceContextEdit {
                tags: Clear,
                ..DaiDeviceContextEdit::default()
            },
            ("tags", r#"["DMZ","web"]"#, "null"),
        ),
        (
            DaiDeviceContextEdit {
                owner: Clear,
                ..DaiDeviceContextEdit::default()
            },
            ("owner", r#""Kim""#, "null"),
        ),
        (
            DaiDeviceContextEdit {
                criticality: Clear,
                ..DaiDeviceContextEdit::default()
            },
            ("criticality", r#""critical""#, "null"),
        ),
        (
            DaiDeviceContextEdit {
                memo: Clear,
                ..DaiDeviceContextEdit::default()
            },
            ("memo", r#""rack \"3\"""#, "null"),
        ),
    ];
    for (version, (edit, change)) in (3..).zip(&clears) {
        assert_eq!(f.edit_now(device, edit).unwrap(), version);
        let (_, entry) = f.changes(device).pop().unwrap();
        assert_eq!(fields(&entry), [*change]);
        // Clearing it again changes nothing.
        assert_eq!(f.edit_now(device, edit).unwrap(), version);
    }
    assert_eq!(f.context(device), no_context());
    assert_eq!(f.changes(device).len(), 6);

    // Not set and normal differ.
    let normal = DaiDeviceContextEdit {
        criticality: Set(DaiCriticality::Normal),
        ..DaiDeviceContextEdit::default()
    };
    assert_eq!(f.edit_now(device, &normal).unwrap(), 7);
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!(fields(&entry), [("criticality", "null", r#""normal""#)]);
}

#[test]
fn an_edit_checks_the_device_and_its_version_first() {
    let f = setup();
    let seen = f.seen_devices(2);
    let (device, old) = (seen[0], seen[1]);
    f.merge(device, &[old]).unwrap();
    let version = f.device(device).version;
    let unknown = Uuid::from_u128(7);
    assert_eq!(
        f.unchanged(|| f.edit(unknown, version, &owner("Kim"))),
        DaiDeviceError::UnknownDevice { device: unknown }
    );
    // An old version is refused with the stored one, also for no change and
    // for a value over its limit.
    for edit in [
        owner("Kim"),
        DaiDeviceContextEdit::default(),
        owner(&"x".repeat(129)),
    ] {
        assert_eq!(
            f.unchanged(|| f.edit(device, version - 1, &edit)),
            DaiDeviceError::StaleDeviceVersion { stored: version }
        );
    }
    // An old id names the current device.
    assert_eq!(f.edit(old, version, &owner("Kim")).unwrap(), version + 1);
    assert_eq!(f.device(device).owner.as_deref(), Some("Kim"));
}

// ---- Several devices ----

#[test]
fn a_bulk_edit_changes_each_device_once() {
    let f = setup();
    let seen = f.seen_devices(3);
    let (one, two, old) = (seen[0], seen[1], seen[2]);
    f.merge(one, &[old]).unwrap();
    f.edit_now(one, &tags(&["Web", "old"])).unwrap();
    f.edit_now(two, &full("web", "Kim", DaiCriticality::Low, "memo"))
        .unwrap();
    let (v1, v2) = (f.device(one).version, f.device(two).version);
    f.bulk(
        &[one, two, old, one],
        &DaiBulkContextEdit {
            // The stored spelling stays, and the first given is taken.
            add_tags: texts(&["WEB", " New ", "new", ""]),
            remove_tags: texts(&["OLD", "absent"]),
            owner: text(" Kim "),
            criticality: Set(DaiCriticality::Low),
        },
    )
    .unwrap();
    assert_eq!(
        context_of(&f.device(one)),
        (
            texts(&["New", "Web"]),
            Some("Kim".to_string()),
            Some(DaiCriticality::Low),
            String::new()
        )
    );
    assert_eq!(f.device(one).version, v1 + 1);
    let (_, entry) = f.changes(one).pop().unwrap();
    assert_eq!(
        (entry.kind, entry.source),
        (ChangeKind::Changed, ChangeSource::Operator)
    );
    assert_eq!(
        fields(&entry),
        [
            ("tags", r#"["old","Web"]"#, r#"["New","Web"]"#),
            ("owner", "null", r#""Kim""#),
            ("criticality", "null", r#""low""#),
        ]
    );
    assert_eq!(f.device(two).version, v2 + 1);
    assert_eq!(f.device(two).memo, "memo");
    let (_, entry) = f.changes(two).pop().unwrap();
    assert_eq!(fields(&entry), [("tags", r#"["web"]"#, r#"["New","web"]"#)]);

    // Only the device it changes gets a version; values left alone stay.
    f.bulk(
        &[one, two],
        &DaiBulkContextEdit {
            remove_tags: texts(&["new"]),
            ..DaiBulkContextEdit::default()
        },
    )
    .unwrap();
    f.edit_now(two, &owner("Lee")).unwrap();
    let (v1, v2) = (f.device(one).version, f.device(two).version);
    f.bulk(
        &[one, two],
        &DaiBulkContextEdit {
            add_tags: texts(&["WEB"]),
            owner: text("Kim"),
            ..DaiBulkContextEdit::default()
        },
    )
    .unwrap();
    assert_eq!((f.device(one).version, f.device(two).version), (v1, v2 + 1));
    f.bulk(
        &[one, two],
        &DaiBulkContextEdit {
            owner: Clear,
            criticality: Clear,
            ..DaiBulkContextEdit::default()
        },
    )
    .unwrap();
    for device in [one, two] {
        let row = f.device(device);
        assert_eq!((row.owner, row.criticality), (None, None));
        assert_eq!(row.tags.len(), 1);
    }
}

#[test]
fn a_bulk_edit_takes_1000_devices_and_refuses_1001() {
    let f = setup();
    let rows: Vec<DaiImportRow> = (0..=DAI_CONTEXT_EDIT_MAX_DEVICES)
        .map(|n| row(&format!("asset-{n}"), &[]))
        .collect();
    let devices: Vec<Uuid> = f.import_at(NOW, &rows).iter().map(device_of).collect();
    let edit = DaiBulkContextEdit {
        add_tags: texts(&["all"]),
        ..DaiBulkContextEdit::default()
    };
    assert_eq!(
        f.unchanged(|| f.bulk(&devices, &edit)),
        DaiDeviceError::TooManyContextDevices { count: 1001 }
    );
    f.bulk(&devices[..DAI_CONTEXT_EDIT_MAX_DEVICES], &edit)
        .unwrap();
    assert_eq!(f.tag_list(), [("all".to_string(), 1000)]);
    let stored = f.devices();
    assert_eq!(stored[&devices[0]].version, 2);
    assert_eq!(stored[&devices[1000]].version, 1);
}

#[test]
fn a_refused_bulk_edit_lists_every_device_at_fault() {
    let f = setup();
    let seen = f.seen_devices(4);
    let (at_limit, over, fine, old) = (seen[0], seen[1], seen[2], seen[3]);
    f.merge(over, &[old]).unwrap();
    let set = |tags| DaiDeviceContextEdit {
        tags: Set(tags),
        ..DaiDeviceContextEdit::default()
    };
    for device in [at_limit, over] {
        f.edit_now(device, &set(numbered(0, 20))).unwrap();
    }
    f.edit_now(fine, &set(numbered(0, 19))).unwrap();
    let add = |tag: &str, remove: &[&str]| DaiBulkContextEdit {
        add_tags: texts(&[tag]),
        remove_tags: texts(remove),
        owner: text("Kim"),
        ..DaiBulkContextEdit::default()
    };
    // By the ids given, once each, in the order given.
    assert_eq!(
        f.unchanged(|| f.bulk(&[old, fine, at_limit, over, old], &add("new", &[]))),
        DaiDeviceError::DevicesOverTagLimit {
            devices: vec![old, at_limit, over]
        }
    );
    let (x, y) = (Uuid::from_u128(9), Uuid::from_u128(3));
    assert_eq!(
        f.unchanged(|| f.bulk(&[x, fine, y, x], &add("new", &[]))),
        DaiDeviceError::UnknownDevices {
            devices: vec![x, y],
            over_tag_limit: vec![]
        }
    );
    // Both kinds of fault at once are both listed.
    let error = f.unchanged(|| f.bulk(&[at_limit, x, fine], &add("new", &[])));
    assert_eq!(
        error,
        DaiDeviceError::UnknownDevices {
            devices: vec![x],
            over_tag_limit: vec![at_limit]
        }
    );
    assert_eq!(
        error.to_string(),
        format!("no device has id {x}, and devices {at_limit} would have more than 20 tags")
    );
    // Both added and removed, in another case.
    assert_eq!(
        f.unchanged(|| f.bulk(&[fine], &add("New", &["t01", " nEW "]))),
        DaiDeviceError::TagAddedAndRemoved
    );
    // A device at the limit may gain one tag and lose another.
    f.bulk(&[at_limit, over, fine], &add("new", &["T19"]))
        .unwrap();
    for device in [at_limit, over, fine] {
        let tags = f.device(device).tags;
        assert_eq!(tags.len(), 20);
        assert!(tags.contains(&"new".to_string()));
    }
}

#[test]
fn a_bulk_edit_takes_each_length_limit_and_refuses_one_above() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let (tag, too_long) = (WIDE.repeat(64), WIDE.repeat(65));
    let edit = |add: &[&str], remove: &[&str], owner: usize| DaiBulkContextEdit {
        add_tags: texts(add),
        remove_tags: texts(remove),
        owner: Set(WIDE.repeat(owner)),
        ..DaiBulkContextEdit::default()
    };
    f.bulk(&[device], &edit(&[&tag], &[], 128)).unwrap();
    assert_eq!(f.device(device).tags, [tag.as_str()]);
    assert_eq!(f.device(device).owner, Some(WIDE.repeat(128)));
    for (add, remove) in [(&[&*too_long][..], &[][..]), (&[][..], &[&*too_long][..])] {
        assert_eq!(
            f.unchanged(|| f.bulk(&[device], &edit(add, remove, 1))),
            DaiDeviceError::TagTooLong { length: 65 }
        );
    }
    assert_eq!(
        f.unchanged(|| f.bulk(&[device], &edit(&[], &[], 129))),
        DaiDeviceError::OwnerTooLong { length: 129 }
    );
    f.bulk(&[device], &edit(&[], &[&tag], 1)).unwrap();
    assert_eq!(f.device(device).tags, texts(&[]));
}

// ---- Import ----

#[test]
fn an_import_row_keeps_clears_and_sets_each_value() {
    let f = setup();
    let given = |asset: &str, n: u8| DaiImportRow {
        tags: Some(texts(&[" web ", "WEB", ""])),
        owner: Some(" Kim ".to_string()),
        criticality: Set(DaiCriticality::Low),
        memo: Some("rack 3".to_string()),
        ..row(asset, &[n])
    };
    let empty = |asset: &str, n: u8| DaiImportRow {
        tags: Some(texts(&[" "])),
        owner: Some(" ".to_string()),
        criticality: Clear,
        memo: Some(String::new()),
        ..row(asset, &[n])
    };
    let context = values("web", "Kim", DaiCriticality::Low, "rack 3");

    // A new device: the values given, or none.
    let device = device_of(&f.import(given("asset-1", 1)));
    assert_eq!(f.context(device), context);
    assert_eq!(f.device(device).version, 1);
    for (asset, row) in [
        ("asset-2", row("asset-2", &[2])),
        ("asset-3", empty("asset-3", 3)),
    ] {
        let created = device_of(&f.import(row));
        assert_eq!(f.context(created), no_context(), "{asset}");
    }

    // An updated one: absent values stay, and the same rows again write
    // nothing.
    for same in [row("asset-1", &[1]), given("asset-1", 1)] {
        let sequence = f.db().latest_sequence_number();
        assert_eq!(f.import(same), DaiImportOutcome::Updated { device });
        assert_eq!(f.db().latest_sequence_number(), sequence);
        assert_eq!(f.context(device), context);
    }
    // One given alone changes alone.
    f.import(DaiImportRow {
        owner: Some(String::new()),
        ..row("asset-1", &[1])
    });
    let (_, entry) = f.changes(device).pop().unwrap();
    assert_eq!(entry.source, ChangeSource::Import);
    assert_eq!(fields(&entry), [("owner", r#""Kim""#, "null")]);
    f.import(empty("asset-1", 1));
    assert_eq!(f.context(device), no_context());
    let (version, entry) = f.changes(device).pop().unwrap();
    assert_eq!(version, 3);
    assert_eq!(
        fields(&entry),
        [
            ("tags", r#"["web"]"#, "null"),
            ("criticality", r#""low""#, "null"),
            ("memo", r#""rack 3""#, "null"),
        ]
    );

    // A device a row attaches to.
    for (n, addr, attach, expected) in [
        (4, "10.0.0.4", row("asset-4", &[4]), context.clone()),
        (5, "10.0.0.5", empty("asset-5", 5), no_context()),
        (
            6,
            "10.0.0.6",
            DaiImportRow {
                tags: Some(texts(&["dmz"])),
                owner: Some("Lee".to_string()),
                criticality: Set(DaiCriticality::Critical),
                memo: Some("rack 4".to_string()),
                ..row("asset-6", &[6])
            },
            values("dmz", "Lee", DaiCriticality::Critical, "rack 4"),
        ),
    ] {
        f.applied(A, &Lease::ack(m(0), addr, n));
        let device = f.owner(n);
        f.edit_now(device, &full("web", "Kim", DaiCriticality::Low, "rack 3"))
            .unwrap();
        assert_eq!(f.import(attach), DaiImportOutcome::Attached { device });
        assert_eq!(f.context(device), expected);
    }
}

#[test]
fn an_import_row_over_a_limit_is_refused_between_two_good_rows() {
    let f = setup();
    let device = f.imported("asset-x", 9);
    f.edit_now(device, &full("web", "Kim", DaiCriticality::Low, "rack 3"))
        .unwrap();
    let with = |tags: Option<Vec<String>>, owner: Option<String>| DaiImportRow {
        tags,
        owner,
        memo: Some("changed".to_string()),
        ..row("asset-x", &[8])
    };
    let cases = [
        (
            with(Some(numbered(0, 21)), None),
            DaiImportRowError::TooManyTags { count: 21 },
        ),
        (
            with(Some(vec![WIDE.repeat(65)]), None),
            DaiImportRowError::TagTooLong { length: 65 },
        ),
        (
            with(None, Some(WIDE.repeat(129))),
            DaiImportRowError::OwnerTooLong { length: 129 },
        ),
    ];
    let before = f.device(device);
    for (n, (refused, error)) in (1u8..).zip(cases) {
        let rows = [
            row(&format!("before-{n}"), &[10 + n]),
            refused,
            row(&format!("after-{n}"), &[20 + n]),
        ];
        let outcomes = f.import_at(NOW, &rows);
        assert!(matches!(outcomes[0], DaiImportOutcome::Created { .. }));
        assert_eq!(outcomes[1], DaiImportOutcome::Error(error));
        assert!(matches!(outcomes[2], DaiImportOutcome::Created { .. }));
        assert_eq!(f.device(device), before);
        assert_eq!(f.changes(device).len(), 2);
        assert_eq!(f.identifier(&mac_id(8)), None);
    }
    // Exactly at each limit it is taken.
    let mut full = numbered(0, 19);
    full.push(WIDE.repeat(64));
    assert_eq!(
        f.import(with(Some(full.clone()), Some(WIDE.repeat(128)))),
        DaiImportOutcome::Updated { device }
    );
    assert_eq!(f.device(device).tags, full);
    assert_eq!(f.device(device).owner, Some(WIDE.repeat(128)));
}

// ---- Merge and split ----

#[test]
fn a_merge_without_choices_takes_what_the_devices_agree_on() {
    // Equal values, and values on one side only.
    let f = setup();
    let seen = f.seen_devices(3);
    let (one, two, three) = (seen[0], seen[1], seen[2]);
    f.edit_now(
        one,
        &DaiDeviceContextEdit {
            tags: Set(texts(&["Web"])),
            owner: text("Kim"),
            ..DaiDeviceContextEdit::default()
        },
    )
    .unwrap();
    f.edit_now(
        two,
        &DaiDeviceContextEdit {
            tags: Set(texts(&["WEB", "Dmz"])),
            memo: text("rack 3"),
            ..owner("Kim")
        },
    )
    .unwrap();
    f.edit_now(
        three,
        &DaiDeviceContextEdit {
            tags: Set(texts(&["DMZ", "a"])),
            // Not set on the others, which does not differ from normal.
            criticality: Set(DaiCriticality::Normal),
            ..DaiDeviceContextEdit::default()
        },
    )
    .unwrap();
    let version = f.device(one).version;
    // The survivor's spelling first, then those of the others in the order
    // given.
    f.merge(one, &[three, two]).unwrap();
    assert_eq!(
        f.context(one),
        (
            texts(&["a", "DMZ", "Web"]),
            Some("Kim".to_string()),
            Some(DaiCriticality::Normal),
            "rack 3".to_string()
        )
    );
    let context_fields = |device: Uuid| -> Vec<(String, String, String)> {
        let (_, entry) = f.changes(device).pop().unwrap();
        assert_eq!(entry.kind, ChangeKind::Merged);
        entry
            .fields
            .into_iter()
            .filter(|field| ["tags", "owner", "criticality", "memo"].contains(&field.path.as_str()))
            .map(|field| (field.path, field.before, field.after))
            .collect()
    };
    let expect = |changes: &[(&str, &str, &str)]| -> Vec<(String, String, String)> {
        changes
            .iter()
            .map(|(p, b, a)| ((*p).to_string(), (*b).to_string(), (*a).to_string()))
            .collect()
    };
    assert_eq!(f.device(one).version, version + 1);
    assert_eq!(
        context_fields(one),
        expect(&[
            ("tags", r#"["Web"]"#, r#"["a","DMZ","Web"]"#),
            ("criticality", "null", r#""normal""#),
            ("memo", "null", r#""rack 3""#),
        ])
    );
    // Each absorbed device's entry has exactly what it had.
    assert_eq!(
        context_fields(two),
        expect(&[
            ("tags", r#"["Dmz","WEB"]"#, "null"),
            ("owner", r#""Kim""#, "null"),
            ("memo", r#""rack 3""#, "null"),
        ])
    );
    assert_eq!(
        context_fields(three),
        expect(&[
            ("tags", r#"["a","DMZ"]"#, "null"),
            ("criticality", r#""normal""#, "null"),
        ])
    );
    assert_eq!(
        f.tag_list(),
        [("a", 1), ("DMZ", 1), ("Web", 1)].map(|(tag, n)| (tag.to_string(), n))
    );
}

#[test]
fn a_merge_of_differing_values_names_exactly_those_and_takes_the_choices() {
    let f = setup();
    let seen = f.seen_devices(3);
    let (one, two, three) = (seen[0], seen[1], seen[2]);
    // Two of the three agree on the owner; the survivor has no memo.
    f.edit_now(
        one,
        &DaiDeviceContextEdit {
            memo: Clear,
            ..full("a", "Kim", DaiCriticality::Low, "")
        },
    )
    .unwrap();
    f.edit_now(two, &full("b", "Kim", DaiCriticality::Low, "x"))
        .unwrap();
    f.edit_now(three, &full("c", "kim", DaiCriticality::Low, "y"))
        .unwrap();
    let needed = |values: &[DaiMergeValue]| DaiDeviceError::MergeChoiceNeeded {
        values: values.to_vec(),
    };
    let others = [two, three];
    let error = f.unchanged(|| f.merge(one, &others));
    assert_eq!(error, needed(&[DaiMergeValue::Owner, DaiMergeValue::Memo]));
    assert_eq!(
        error.to_string(),
        "the devices to merge differ in owner, memo; choose the value to keep"
    );
    // A choice of one leaves the other to be asked for.
    assert_eq!(
        f.unchanged(|| f.merge_choosing(one, &others, &owner("Kim"))),
        needed(&[DaiMergeValue::Memo])
    );
    f.edit_now(
        three,
        &DaiDeviceContextEdit {
            criticality: Set(DaiCriticality::Normal),
            ..DaiDeviceContextEdit::default()
        },
    )
    .unwrap();
    assert_eq!(
        f.unchanged(|| f.merge(one, &others)),
        needed(&[
            DaiMergeValue::Owner,
            DaiMergeValue::Criticality,
            DaiMergeValue::Memo
        ])
    );
    // A value no device has, none, and one of the devices'.
    f.merge_choosing(
        one,
        &others,
        &DaiDeviceContextEdit {
            tags: Set(texts(&["z", "B"])),
            owner: text(" Park "),
            criticality: Clear,
            memo: text("y"),
        },
    )
    .unwrap();
    assert_eq!(
        f.context(one),
        (
            texts(&["B", "z"]),
            Some("Park".to_string()),
            None,
            "y".to_string()
        )
    );
    // The values not chosen are in the entries of the absorbed devices.
    let (_, entry) = f.changes(two).pop().unwrap();
    let field = |path: &str| {
        let field = entry.fields.iter().find(|field| field.path == path);
        field.map(|field| (field.before.clone(), field.after.clone()))
    };
    for (path, before) in [
        ("tags", r#"["b"]"#),
        ("owner", r#""Kim""#),
        ("criticality", r#""low""#),
        ("memo", r#""x""#),
    ] {
        let expected = Some((before.to_string(), "null".to_string()));
        assert_eq!(field(path), expected, "{path}");
    }
}

#[test]
fn a_merge_choice_applies_also_where_the_devices_agree() {
    let f = setup();
    let seen = f.seen_devices(3);
    for device in &seen {
        f.edit_now(*device, &full("a", "Kim", DaiCriticality::Low, "x"))
            .unwrap();
    }
    f.merge_choosing(
        seen[0],
        &seen[1..2],
        &DaiDeviceContextEdit {
            tags: Set(vec![]),
            owner: text(" "),
            criticality: Set(DaiCriticality::Critical),
            memo: Clear,
        },
    )
    .unwrap();
    assert_eq!(
        f.context(seen[0]),
        (
            Vec::new(),
            None,
            Some(DaiCriticality::Critical),
            String::new()
        )
    );
    // No choice: kept.
    f.edit_now(seen[0], &full("a", "Kim", DaiCriticality::Low, "x"))
        .unwrap();
    f.merge(seen[0], &seen[2..]).unwrap();
    assert_eq!(
        f.context(seen[0]),
        values("a", "Kim", DaiCriticality::Low, "x")
    );
}

#[test]
fn a_merge_holds_the_union_and_the_choices_against_the_limits() {
    let f = setup();
    let seen = f.seen_devices(3);
    let set = |tags| DaiDeviceContextEdit {
        tags: Set(tags),
        ..DaiDeviceContextEdit::default()
    };
    f.edit_now(seen[0], &set(numbered(0, 12))).unwrap();
    f.edit_now(seen[1], &set(numbered(10, 20))).unwrap();
    f.edit_now(seen[2], &set(numbered(20, 21))).unwrap();
    assert_eq!(
        f.unchanged(|| f.merge(seen[0], &seen[1..])),
        DaiDeviceError::TooManyTags { count: 21 }
    );
    let choose = |choices: &DaiDeviceContextEdit| f.merge_choosing(seen[0], &seen[1..], choices);
    assert_eq!(
        f.unchanged(|| choose(&set(numbered(0, 21)))),
        DaiDeviceError::TooManyTags { count: 21 }
    );
    assert_eq!(
        f.unchanged(|| choose(&set(vec![WIDE.repeat(65)]))),
        DaiDeviceError::TagTooLong { length: 65 }
    );
    assert_eq!(
        f.unchanged(|| choose(&owner(&WIDE.repeat(129)))),
        DaiDeviceError::OwnerTooLong { length: 129 }
    );
    // Exactly 20 in the union, and then each limit exactly in the choices.
    f.merge(seen[0], &seen[1..2]).unwrap();
    assert_eq!(f.device(seen[0]).tags, numbered(0, 20));
    let mut chosen = numbered(0, 19);
    chosen.push(WIDE.repeat(64));
    f.merge_choosing(
        seen[0],
        &seen[2..],
        &DaiDeviceContextEdit {
            owner: Set(WIDE.repeat(128)),
            ..set(chosen.clone())
        },
    )
    .unwrap();
    assert_eq!(f.device(seen[0]).tags, chosen);
    assert_eq!(f.device(seen[0]).owner, Some(WIDE.repeat(128)));
}

#[test]
fn a_refused_merge_of_devices_with_radius_accounts_changes_nothing() {
    use review_protocol::types::DaiAcctStatus;

    let f = setup();
    let session = radius(m(0), DaiAcctStatus::Start, Some("10.0.0.9"));
    f.observed(A, &session, m(0), m(0));
    let absorbed = f.binding("10.0.0.9", m(0)).device;
    f.applied(A, &long(m(1), "10.0.0.1", 1));
    let survivor = f.owner(1);
    assert_eq!(f.count("dai device accounts"), 1);
    let accounts = f.rows("dai device accounts");
    f.edit_now(survivor, &owner("Kim")).unwrap();
    f.edit_now(absorbed, &owner("Lee")).unwrap();
    assert_eq!(
        f.unchanged(|| f.merge(survivor, &[absorbed])),
        DaiDeviceError::MergeChoiceNeeded {
            values: vec![DaiMergeValue::Owner]
        }
    );
    let tags_of = |from, to| DaiDeviceContextEdit {
        tags: Set(numbered(from, to)),
        owner: text("Kim"),
        ..DaiDeviceContextEdit::default()
    };
    f.edit_now(survivor, &tags_of(0, 20)).unwrap();
    f.edit_now(absorbed, &tags_of(20, 21)).unwrap();
    assert_eq!(
        f.unchanged(|| f.merge(survivor, &[absorbed])),
        DaiDeviceError::TooManyTags { count: 21 }
    );
    // The refusal for different asset ids, too.
    f.import(row("asset-1", &[1]));
    let mac = Identifier::mac("00:00:00:00:00:09");
    f.import(DaiImportRow {
        macs: vec![vec![0, 0, 0, 0, 0, 9]],
        ..row("asset-2", &[])
    });
    assert_eq!(f.identifier(&mac).unwrap().device, Some(absorbed));
    assert!(matches!(
        f.unchanged(|| f.merge(survivor, &[absorbed])),
        DaiDeviceError::AssetIdConflict { .. }
    ));
    assert_eq!(f.rows("dai device accounts"), accounts);
}

#[test]
fn a_split_leaves_the_context_on_the_original() {
    let f = setup();
    let device = device_of(&f.import(row("asset-1", &[1, 2])));
    f.edit_now(device, &full("a", "Kim", DaiCriticality::Low, "x"))
        .unwrap();
    let new = f.split(device, &[mac_id(2)]).unwrap();
    assert_eq!(
        f.context(device),
        values("a", "Kim", DaiCriticality::Low, "x")
    );
    assert_eq!(f.context(new), no_context());
}

// ---- Reads ----

#[test]
fn the_reads_return_the_context_and_the_memo_in_the_detail_only() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let plain = f.imported("asset-2", 2);
    f.edit_now(device, &full("a", "Kim", DaiCriticality::Low, "x"))
        .unwrap();
    let (tags, owner, criticality, memo) = values("a", "Kim", DaiCriticality::Low, "x");
    let page = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 10,
    };
    let list = f
        .store
        .dai_devices(CUSTOMER, &DaiDeviceFilter::default(), &page, NOW)
        .unwrap()
        .rows;
    let by_id = f
        .store
        .dai_devices_by_id(CUSTOMER, &[device, plain], NOW)
        .unwrap()
        .into_iter()
        .filter_map(|(_, row)| row);
    let mut rows = 0;
    for row in list.into_iter().chain(by_id) {
        rows += 1;
        let expected = if row.device == device {
            (tags.clone(), owner.clone(), criticality)
        } else {
            (Vec::new(), None, None)
        };
        assert_eq!((row.tags, row.owner, row.criticality), expected);
    }
    assert_eq!(rows, 4);
    let detail = f.store.dai_device(CUSTOMER, device, NOW).unwrap().unwrap();
    assert_eq!(
        (detail.tags, detail.owner, detail.criticality, detail.memo),
        (tags, owner, criticality, memo)
    );
    let entry = f.history(device).remove(0);
    assert_eq!(entry.fields[2].path, "criticality");
    assert_eq!(entry.fields[2].after, r#""low""#);
}

#[test]
fn each_filter_selects_the_right_devices() {
    let f = setup();
    let devices: Vec<Uuid> = (1..=4)
        .map(|n| f.imported(&format!("asset-{n}"), n))
        .collect();
    let (web, dmz, normal, plain) = (devices[0], devices[1], devices[2], devices[3]);
    f.edit_now(web, &full("Web", "Kim Lee", DaiCriticality::Critical, "x"))
        .unwrap();
    f.edit_now(dmz, &full("DMZ", "ÄNNE", DaiCriticality::Low, "x"))
        .unwrap();
    f.edit_now(
        normal,
        &DaiDeviceContextEdit {
            owner: Keep,
            ..full("web", "", DaiCriticality::Normal, "")
        },
    )
    .unwrap();
    let all = DaiDeviceFilter::default;
    let by_tags = |tags: &[&str]| DaiDeviceFilter {
        tags: Some(texts(tags)),
        ..all()
    };
    let by_criticality = |values: &[DaiCriticality]| DaiDeviceFilter {
        criticalities: Some(values.to_vec()),
        ..all()
    };
    let by_owner = |part: &str| DaiDeviceFilter {
        owner: Some(part.to_string()),
        ..all()
    };
    let without = |without| DaiDeviceFilter {
        without_owner: Some(without),
        ..all()
    };
    let every = [web, dmz, normal, plain];
    let cases: [(DaiDeviceFilter, &[Uuid]); 17] = [
        (all(), &every),
        (by_tags(&["WEB"]), &[web, normal]),
        (by_tags(&[" dmz ", "web"]), &[web, dmz, normal]),
        // A tag is matched as a whole.
        (by_tags(&["we", ""]), &[]),
        (by_tags(&[]), &[]),
        (by_criticality(&[DaiCriticality::Critical]), &[web]),
        (by_criticality(&[DaiCriticality::Normal]), &[normal, plain]),
        (
            by_criticality(&[DaiCriticality::Low, DaiCriticality::Normal]),
            &[dmz, normal, plain],
        ),
        (by_criticality(&[]), &[]),
        (by_owner(" M LEE "), &[web]),
        (by_owner("änn"), &[dmz]),
        (by_owner("nobody"), &[]),
        (by_owner(" "), &every),
        (without(true), &[normal, plain]),
        (without(false), &[web, dmz]),
        // Together with each other and with an earlier filter.
        (
            DaiDeviceFilter {
                criticalities: Some(vec![DaiCriticality::Normal]),
                without_owner: Some(true),
                verdicts: Some(vec![DaiVerdict::Observed]),
                ..by_tags(&["web"])
            },
            &[normal],
        ),
        (
            DaiDeviceFilter {
                without_owner: Some(true),
                ..by_owner("kim")
            },
            &[],
        ),
    ];
    for (filter, expected) in cases {
        let expected = expected.iter().copied().collect();
        assert_eq!(f.listed(&filter), expected, "{filter:?}");
    }
    // The total counts the matching devices on every page.
    let page = DaiPageRequest {
        from: None,
        direction: DaiPageDirection::Forward,
        limit: 1,
    };
    let page = f
        .store
        .dai_devices(CUSTOMER, &by_tags(&["web"]), &page, NOW)
        .unwrap();
    assert_eq!((page.rows.len(), page.total, page.has_more), (1, 2, true));
}

#[test]
fn the_tag_list_counts_spellings_together() {
    let f = setup();
    assert_eq!(f.tag_list(), []);
    let devices: Vec<Uuid> = (1..=4)
        .map(|n| f.imported(&format!("asset-{n}"), n))
        .collect();
    assert_eq!(f.tag_list(), []);
    for (device, given) in devices.iter().zip([
        &["web", "b"][..],
        &["Web", "a", "tie"],
        &["Web", "C"],
        &["TIE"],
    ]) {
        f.edit_now(*device, &tags(given)).unwrap();
    }
    let expect = |list: &[(&str, usize)]| {
        list.iter()
            .map(|(t, n)| ((*t).into(), *n))
            .collect::<Vec<_>>()
    };
    // Ordered ignoring case; an equal split shows the first in order.
    assert_eq!(
        f.tag_list(),
        expect(&[("a", 1), ("b", 1), ("C", 1), ("TIE", 2), ("Web", 3)])
    );
    // A tag's last use removed, and another customer without tags.
    f.edit_now(devices[1], &tags(&["Web"])).unwrap();
    f.edit_now(devices[3], &tags(&[])).unwrap();
    assert_eq!(f.tag_list(), expect(&[("b", 1), ("C", 1), ("Web", 3)]));
    assert_eq!(f.store.dai_device_tags(OTHER).unwrap(), []);
}

// ---- The store methods and races ----

#[test]
fn the_store_methods_edit_at_the_current_time() {
    let f = setup();
    let device = f.imported("asset-1", 1);
    let version = f
        .store
        .set_dai_device_context(CUSTOMER, device, 1, &owner("Kim"))
        .unwrap();
    assert_eq!(version, 2);
    f.store
        .edit_dai_device_contexts(
            CUSTOMER,
            &[device],
            &DaiBulkContextEdit {
                add_tags: texts(&["a"]),
                ..DaiBulkContextEdit::default()
            },
        )
        .unwrap();
    assert_eq!(f.device(device).version, 3);
    let times: Vec<i64> = f.changes(device).iter().map(|(_, e)| e.time).collect();
    assert!(times[1] > NOW && times[2] >= times[1]);
    // Another customer's device is unknown.
    assert_eq!(
        refusal(
            f.store
                .set_dai_device_context(OTHER, device, 3, &owner("Kim"))
        ),
        DaiDeviceError::UnknownDevice { device }
    );
}

/// An ACK of MAC 1 with a name, which raises the version of its device.
fn naming() -> DaiObservationBody {
    Lease {
        hostname: Some("renamed"),
        ..long(m(10), "10.0.0.1", 1)
    }
    .body()
}

#[test]
fn an_edit_racing_an_observation_is_refused_only_if_that_raises_the_version() {
    let f = setup();
    let device = f.seen_devices(1)[0];
    // Only the last seen time moves: both stand.
    set_before_operation_commit_hook(Box::new(|db| {
        apply_in(db, &long(m(5), "10.0.0.1", 1).body(), m(5));
    }));
    assert_eq!(f.edit(device, 1, &owner("Kim")).unwrap(), 2);
    let row = f.device(device);
    assert_eq!((row.last_seen, row.version), (Some(m(5)), 2));
    assert_eq!(row.owner.as_deref(), Some("Kim"));

    // The version moves: refused with the stored one, the observation kept.
    set_before_operation_commit_hook(Box::new(|db| apply_in(db, &naming(), m(10))));
    assert_eq!(
        refusal(f.edit(device, 2, &owner("Lee"))),
        DaiDeviceError::StaleDeviceVersion { stored: 3 }
    );
    let row = f.device(device);
    assert_eq!(row.owner.as_deref(), Some("Kim"));
    assert_eq!(row.representative_name(), Some("renamed"));

    // An edit committing inside an application keeps both, too.
    set_before_apply_commit_hook(Box::new(move |db| {
        open_dai(db)
            .set_device_context(CUSTOMER, device, 3, &owner("Park"), &NOW)
            .unwrap();
    }));
    f.applied(A, &long(m(20), "10.0.0.1", 1));
    let row = f.device(device);
    assert_eq!(row.owner.as_deref(), Some("Park"));
    assert_eq!((row.last_seen, row.version), (Some(m(20)), 4));
}

#[test]
fn a_bulk_edit_and_a_merge_racing_an_observation_keep_both() {
    let f = setup();
    let seen = f.seen_devices(2);
    set_before_operation_commit_hook(Box::new(|db| apply_in(db, &naming(), m(10))));
    f.bulk(
        &seen,
        &DaiBulkContextEdit {
            add_tags: texts(&["a"]),
            owner: text("Kim"),
            ..DaiBulkContextEdit::default()
        },
    )
    .unwrap();
    let row = f.device(seen[0]);
    assert_eq!(row.representative_name(), Some("renamed"));
    assert_eq!((row.owner.as_deref(), row.version), (Some("Kim"), 3));
    let versions: Vec<u64> = f.changes(seen[0]).iter().map(|(v, _)| *v).collect();
    assert_eq!(versions, [1, 2, 3]);

    f.edit_now(seen[1], &owner("Lee")).unwrap();
    set_before_operation_commit_hook(Box::new(|db| {
        let lease = Lease {
            hostname: Some("second"),
            ..long(m(15), "10.0.0.2", 2)
        };
        apply_in(db, &lease.body(), m(15));
    }));
    f.merge_choosing(seen[0], &seen[1..], &owner("Lee"))
        .unwrap();
    let row = f.device(seen[0]);
    assert_eq!(row.owner.as_deref(), Some("Lee"));
    assert_eq!(row.tags, ["a"]);
    assert!(row.names.iter().any(|name| name.value == "second"));
    assert_eq!(f.binding("10.0.0.2", m(0)).last_strong, m(15));
    drop(f);

    // A refusal decided before an edit that resolves it is retried.
    let f = setup();
    let seen = f.seen_devices(2);
    let (one, two) = (seen[0], seen[1]);
    f.edit_now(one, &owner("Kim")).unwrap();
    f.edit_now(two, &owner("Lee")).unwrap();
    set_before_operation_commit_hook(Box::new(move |db| {
        open_dai(db)
            .set_device_context(CUSTOMER, two, 2, &owner("Kim"), &NOW)
            .unwrap();
    }));
    f.merge(one, &[two]).unwrap();
    assert_eq!(f.device(one).owner.as_deref(), Some("Kim"));
}
