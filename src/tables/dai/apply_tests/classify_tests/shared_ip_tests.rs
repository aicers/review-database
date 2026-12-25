//! Shared-address diversity, ownership and role regression tests.
use super::*;
use crate::{
    DaiDeviceRole, DaiInferenceEvidence, DaiSharedIpCandidateError, DaiSharedIpCandidateState,
    DaiSubjectKind, PackSynRule,
};

const DAY_NS: i64 = 86_400 * NS;

fn diversity_pack(pack: &mut ClassificationPack) {
    pack.syn.clear();
    for (window, family) in [
        (1, DaiOsFamily::Windows),
        (2, DaiOsFamily::Linux),
        (3, DaiOsFamily::Macos),
        (4, DaiOsFamily::Bsd),
    ] {
        pack.syn.push(PackSynRule {
            id: format!("syn-diversity-{window}"),
            ttl: 64,
            df: true,
            window,
            window_scale: None,
            mss: None,
            options: vec![],
            result: serde_json::from_value(serde_json::json!({"os_family": family})).unwrap(),
            grade: DaiConfidence::Medium,
        });
    }
}

fn syn(window: u16) -> Body {
    Body::SynFingerprint {
        ip: ip(ADDR),
        mac: None,
        tcp_flags: 2,
        ip_ttl: 64,
        df: true,
        window,
        window_scale: None,
        mss: None,
        options: vec![],
    }
}

fn diverse() -> Fixture {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    apply_pack(&f.store, "20261218.1", diversity_pack);
    f
}

fn candidates(f: &Fixture) -> Vec<crate::DaiSharedIpCandidate> {
    f.store.dai_shared_ip_candidates(CUSTOMER, true).unwrap()
}

fn declare(f: &Fixture, owner_device: Option<Uuid>, now: i64) {
    let revision = f.store.dai_shared_ips(CUSTOMER).unwrap().revision;
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            revision,
            &[DaiSharedIpEntry {
                site,
                ip: ip(ADDR),
                memo: String::new(),
                owner_device,
            }],
            now,
        )
        .unwrap();
}

#[test]
fn diversity_counts_unbound_syn_per_first_seen_utc_date_and_is_idempotent() {
    let f = diverse();
    for window in 1..=2 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    assert_eq!(candidates(&f), Vec::new());
    observe(&f.store, &syn(3), NOON + DAY_NS, NOW + DAY_NS);
    assert_eq!(candidates(&f), Vec::new());
    observe(&f.store, &syn(3), NOON, NOW + DAY_NS);
    let initial = candidates(&f);
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].os_families.len(), 3);
    assert_eq!(initial[0].last_date, NOON.div_euclid(DAY_NS));
    observe(&f.store, &syn(3), NOON, NOW + DAY_NS);
    assert_eq!(candidates(&f), initial);
    observe(&f.store, &syn(4), NOON, NOW + DAY_NS);
    assert_eq!(candidates(&f)[0].os_families.len(), 4);
    for window in 1..=2 {
        observe(&f.store, &syn(window), NOON + DAY_NS, NOW + DAY_NS);
    }
    assert_eq!(candidates(&f)[0].last_date, initial[0].last_date + 1);
    assert_eq!(candidates(&f)[0].os_families.len(), 3);
    observe(&f.store, &syn(4), NOON - DAY_NS, NOW + DAY_NS);
    for window in 1..=2 {
        observe(&f.store, &syn(window), NOON - DAY_NS, NOW + DAY_NS);
    }
    assert_eq!(candidates(&f)[0].first_date, initial[0].first_date - 1);
    assert_eq!(candidates(&f)[0].os_families.len(), 3);
}

#[test]
fn diversity_keeps_observations_on_opposite_sides_of_utc_midnight_separate() {
    let f = diverse();
    let midnight = (NOON.div_euclid(DAY_NS) + 1) * DAY_NS;
    for window in 1..=2 {
        observe(&f.store, &syn(window), midnight - 1, midnight + NS);
    }
    observe(&f.store, &syn(3), midnight, midnight + NS);
    assert_eq!(candidates(&f), Vec::new());
    observe(&f.store, &syn(3), midnight - 1, midnight + NS);
    let raised = candidates(&f);
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].first_date, midnight.div_euclid(DAY_NS) - 1);
    assert_eq!(raised[0].last_date, raised[0].first_date);
    for window in 1..=2 {
        observe(&f.store, &syn(window), midnight, midnight + NS);
    }
    assert_eq!(candidates(&f)[0].last_date, midnight.div_euclid(DAY_NS));
}

#[test]
fn diversity_is_isolated_by_site_and_equal_dates_sort_by_site_token() {
    let f = diverse();
    let first_site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let second_site = f
        .dai()
        .create_site(CUSTOMER, "other", &[], &[], &NOW)
        .unwrap();
    let count = |site: &str, window| {
        f.dai()
            .write(|txn| {
                f.dai().count_ip_os(
                    txn,
                    CUSTOMER,
                    site,
                    &syn(window),
                    NOON,
                    &super::super::super::classify::Classifier::new(NOW),
                )
            })
            .unwrap();
    };
    count(&first_site, 1);
    count(&first_site, 2);
    count(&second_site, 3);
    assert_eq!(candidates(&f), Vec::new());
    count(&second_site, 1);
    count(&second_site, 2);
    assert_eq!(candidates(&f)[0].site, second_site);
    count(&first_site, 3);
    let listed = candidates(&f);
    let mut sites = [first_site, second_site];
    sites.sort_unstable();
    assert_eq!(listed.len(), 2);
    assert_eq!((&listed[0].site, &listed[1].site), (&sites[0], &sites[1]));
    assert!(listed.iter().all(|row| row.os_families.len() == 3));
}

#[test]
fn dismissal_uses_operation_time_and_declaration_allows_a_fresh_candidate() {
    let f = diverse();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let error = f
        .store
        .dismiss_dai_shared_ip_candidate(CUSTOMER, &site, ip(ADDR), NOW)
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<DaiSharedIpCandidateError>(),
        Some(DaiSharedIpCandidateError::NotFound)
    ));
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    let dismissed = NOW + 400 * DAY_NS;
    f.store
        .dismiss_dai_shared_ip_candidate(CUSTOMER, &site, ip(ADDR), dismissed)
        .unwrap();
    f.store
        .dismiss_dai_shared_ip_candidate(CUSTOMER, &site, ip(ADDR), dismissed + DAY_NS)
        .unwrap();
    observe(&f.store, &syn(4), NOON, dismissed);
    assert_eq!(candidates(&f)[0].dismissed_at, Some(dismissed));
    assert_eq!(
        candidates(&f)[0].state,
        DaiSharedIpCandidateState::Dismissed
    );
    assert_eq!(
        f.store.dai_shared_ip_candidates(CUSTOMER, false).unwrap(),
        Vec::new()
    );
    f.dai()
        .retain_shared_candidates(dismissed + 365 * DAY_NS)
        .unwrap();
    assert_eq!(candidates(&f).len(), 1);
    f.dai()
        .retain_shared_candidates(dismissed + 365 * DAY_NS + 1)
        .unwrap();
    assert_eq!(candidates(&f), Vec::new());
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    declare(&f, None, NOW);
    assert_eq!(candidates(&f), Vec::new());
    observe(&f.store, &syn(4), NOON, NOW);
    assert_eq!(candidates(&f), Vec::new());
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], NOW + NS)
        .unwrap();
    observe(&f.store, &syn(1), NOON, NOW + NS);
    assert_eq!(candidates(&f).len(), 1);
}

#[test]
fn ownership_preserves_pack_roles_after_assignment_and_recompute() {
    let f = classified();
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    observe(&f.store, &service(53), NOON + NS, NOW);
    let owner = f.holder(acme(1));
    let roles = f.stored(owner).unwrap().roles;
    assert_eq!(roles.len(), 1);
    let dns = roles.first().unwrap();
    assert_eq!(dns.role, DaiDeviceRole::DnsServer);
    assert_eq!(dns.origin, DaiInferenceOrigin::Pack);
    assert_eq!(dns.grade, Some(DaiConfidence::Medium));
    assert_eq!(
        dns.evidence,
        [DaiInferenceEvidence {
            input: DaiInputKind::Service,
            rule_id: Some("role-2".into()),
            observed: "53/tcp".into(),
        }]
    );

    let assert_roles = || {
        let roles = f.stored(owner).unwrap().roles;
        assert_eq!(roles.len(), 2);
        assert_eq!(
            roles
                .iter()
                .find(|role| role.role == DaiDeviceRole::DnsServer),
            Some(dns)
        );
        let owners: Vec<_> = roles
            .iter()
            .filter(|role| role.role == DaiDeviceRole::SharedIpOwner)
            .collect();
        assert_eq!(owners.len(), 1);
        let role = owners.first().unwrap();
        assert_eq!(role.origin, DaiInferenceOrigin::DeviceOperator);
        assert_eq!(role.grade, None);
        assert_eq!(role.evidence, Vec::new());
    };
    declare(&f, Some(owner), NOW);
    assert_roles();
    apply_pack(&f.store, "20261219.1", |_| {});
    f.finish_recompute();
    assert_roles();
    f.assert_current(owner);
}

#[test]
fn resolve_evidence_gap_retains_named_owner_and_ip_subject() {
    let f = classified();
    let owner = f.import_rows(&[DaiImportRow {
        name: Some("gateway".into()),
        ..row("gateway", &[acme(1)])
    }])[0];
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    observe(&f.store, &service(53), NOON + NS, NOW);
    declare(&f, Some(owner), NOW);
    super::super::read_tests::collecting(&f, A, NOON + NS);
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: vec![],
                ip: ip(ADDR),
                when: DaiResolveWhen::At(NOON + 2 * NS),
            }],
            crate::DaiResolveOptions {
                with_explanation: true,
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(answer.kind, DaiSubjectKind::EvidenceGap);
    assert_ne!(answer.explanation.unwrap().gap_causes, Vec::new());
    assert_eq!(answer.owner_device, Some(owner));
    assert_eq!(answer.owner_device_name.as_deref(), Some("gateway"));
    assert_eq!(answer.subject, format!("ip:{ADDR}"));
    assert_eq!(answer.devices, Vec::<Uuid>::new());
    assert!(answer.device_name.is_none());
    assert!(answer.classification.is_none());
    assert_eq!(answer.evidence_sources, Vec::new());
    assert!(answer.certainty.is_none());
}

#[test]
fn owners_compute_roles_without_a_pack_and_transfer_on_merge() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    observe(&f.store, &ack_at(NOON, "10.0.0.2", acme(2)), NOON, NOW);
    let (a, b) = (f.holder(acme(1)), f.holder(acme(2)));
    let before = f.device(a).version;
    declare(&f, Some(a), NOW);
    assert_eq!(f.device(a).version, before + 1);
    let roles = f.stored(a).unwrap().roles;
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].role, DaiDeviceRole::SharedIpOwner);
    assert_eq!(roles[0].origin, DaiInferenceOrigin::DeviceOperator);
    assert!(roles[0].grade.is_none() && roles[0].evidence.is_empty());
    assert!(f.stored(a).unwrap().device_type.inferred.is_none());
    declare(&f, Some(a), NOW + NS);
    assert_eq!(f.device(a).version, before + 1);
    f.dai()
        .merge_devices(
            CUSTOMER,
            b,
            &[a],
            &crate::DaiDeviceContextEdit::default(),
            &(NOW + 2 * NS),
        )
        .unwrap();
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].owner_device,
        Some(b)
    );
    assert_eq!(f.store.dai_shared_ips(CUSTOMER).unwrap().revision, 2);
    declare(&f, Some(a), NOW + 3 * NS);
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].owner_device,
        Some(b)
    );
    apply_pack(&f.store, "20261218.1", |_| {});
    f.finish_recompute();
    f.assert_current(b);
    declare(&f, None, NOW + 4 * NS);
    assert_eq!(f.stored(b).unwrap().roles, Vec::new());
    let stored = f.store.dai_shared_ips(CUSTOMER).unwrap();
    let site = stored.entries[0].site.clone();
    assert!(
        f.store
            .replace_dai_shared_ips(
                CUSTOMER,
                stored.revision,
                &[DaiSharedIpEntry {
                    site,
                    ip: ip(ADDR),
                    memo: String::new(),
                    owner_device: Some(Uuid::nil()),
                }],
                NOW
            )
            .is_err()
    );
    assert_eq!(f.store.dai_shared_ips(CUSTOMER).unwrap(), stored);
}

#[test]
fn user_agents_require_client_http_and_medium_and_derive_name_families() {
    for bound in [false, true] {
        let f = diverse();
        apply_pack(&f.store, "20261219.1", |pack| {
            diversity_pack(pack);
            let base = pack.ua_map[0].clone();
            pack.ua_map.clear();
            for (index, result) in [
                serde_json::json!({"os_family":"windows"}),
                serde_json::json!({"os_name":"Ubuntu"}),
                serde_json::json!({"os_family":"macos"}),
            ]
            .into_iter()
            .enumerate()
            {
                let mut rule = base.clone();
                rule.id = format!("ua-diversity-{index}");
                rule.result = serde_json::from_value(result).unwrap();
                rule.grade = DaiConfidence::High;
                pack.ua_map.push(rule);
            }
        });
        if bound {
            observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
        }
        let mut body = Body::SoftwareString {
            ip: ip(ADDR),
            side: DaiSide::Server,
            source: DaiSoftwareSource::HttpUserAgent,
            text: "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0".into(),
        };
        observe(&f.store, &body, NOON + NS, NOW);
        assert_eq!(candidates(&f), Vec::new());
        if let Body::SoftwareString { side, source, .. } = &mut body {
            *side = DaiSide::Client;
            *source = DaiSoftwareSource::Ssh;
        }
        observe(&f.store, &body, NOON + 2 * NS, NOW);
        assert_eq!(candidates(&f), Vec::new());
        if let Body::SoftwareString { source, .. } = &mut body {
            *source = DaiSoftwareSource::HttpUserAgent;
        }
        observe(&f.store, &body, NOON + 3 * NS, NOW);
        assert_eq!(candidates(&f)[0].os_families.len(), 3);
        assert!(candidates(&f)[0].os_families.contains(&DaiOsFamily::Linux));
    }
}

#[test]
fn no_pack_and_low_syn_rules_do_not_count() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    assert_eq!(candidates(&f), Vec::new());
    apply_pack(&f.store, "20261218.1", |pack| {
        diversity_pack(pack);
        for rule in &mut pack.syn {
            rule.grade = DaiConfidence::Low;
        }
    });
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    assert_eq!(candidates(&f), Vec::new());
    assert_eq!(f.count(super::super::super::super::DAI_IP_OS_FAMILIES), 0);
}

#[test]
fn candidate_and_daily_retention_use_utc_date_limits() {
    let f = diverse();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    let date_start = NOON.div_euclid(DAY_NS) * DAY_NS;
    f.dai()
        .retain_shared_candidates(date_start + 8 * DAY_NS - 1)
        .unwrap();
    assert_eq!(f.count(super::super::super::super::DAI_IP_OS_FAMILIES), 1);
    f.dai()
        .retain_shared_candidates(date_start + 8 * DAY_NS)
        .unwrap();
    assert_eq!(f.count(super::super::super::super::DAI_IP_OS_FAMILIES), 0);
    assert_eq!(candidates(&f).len(), 1);
    f.dai()
        .retain_shared_candidates(date_start + 31 * DAY_NS - 1)
        .unwrap();
    assert_eq!(candidates(&f).len(), 1);
    f.dai()
        .retain_shared_candidates(date_start + 31 * DAY_NS)
        .unwrap();
    assert_eq!(candidates(&f), Vec::new());
}

#[test]
fn declaration_and_dismissal_racing_application_keep_the_operator_decision() {
    for dismissed in [false, true] {
        let f = diverse();
        for window in 1..=3 {
            observe(&f.store, &syn(window), NOON, NOW);
        }
        let site = f.store.ensure_default_site(CUSTOMER).unwrap();
        set_before_apply_commit_hook(Box::new(move |db| {
            let dai = open_dai(db);
            if dismissed {
                dai.dismiss_shared_candidate(CUSTOMER, &site, ip(ADDR), NOW)
                    .unwrap();
            } else {
                dai.replace_shared_ips(
                    CUSTOMER,
                    0,
                    &[DaiSharedIpEntry {
                        site,
                        ip: ip(ADDR),
                        memo: String::new(),
                        owner_device: None,
                    }],
                    NOW,
                )
                .unwrap();
            }
        }));
        observe(&f.store, &syn(4), NOON, NOW);
        if dismissed {
            assert_eq!(
                candidates(&f)[0].state,
                DaiSharedIpCandidateState::Dismissed
            );
            assert_eq!(candidates(&f)[0].os_families.len(), 3);
        } else {
            assert_eq!(candidates(&f), Vec::new());
        }
    }
}

#[test]
fn resolve_exposes_only_the_owner_metadata_and_undeclaration_removes_the_role() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let owner = f.import_rows(&[row("gateway", &[acme(1)])])[0];
    declare(&f, Some(owner), NOW);
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: vec![],
                ip: ip(ADDR),
                when: DaiResolveWhen::At(NOON),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(answer.owner_device, Some(owner));
    assert!(answer.owner_device_name.is_none());
    assert!(
        answer.devices.is_empty()
            && answer.device_name.is_none()
            && answer.classification.is_none()
            && answer.certainty.is_none()
            && answer.evidence_sources.is_empty()
    );
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], NOW + NS)
        .unwrap();
    assert_eq!(f.stored(owner).unwrap().roles, Vec::new());
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: vec![],
                ip: ip(ADDR),
                when: DaiResolveWhen::At(NOON),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW + NS,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert!(answer.owner_device.is_none() && answer.owner_device_name.is_none());
}

#[test]
fn ownership_edits_preserve_pending_vendor_pack_changes() {
    let f = classified();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let owner = f.import_rows(&[row("gateway", &[acme(1)])])[0];
    let entries = [ADDR, "10.0.0.2"].map(|addr| DaiSharedIpEntry {
        site: site.clone(),
        ip: ip(addr),
        memo: String::new(),
        owner_device: Some(owner),
    });
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &entries, NOW)
        .unwrap();
    let before = f.stored(owner).unwrap();
    let version = f.device(owner).version;
    let changes = f.changes(owner).len();
    apply_pack(&f.store, "20261219.1", |pack| {
        pack.oui[0].vendor = "Globex".to_string();
    });
    assert_eq!(f.values(owner), "- - - - Acme:low");
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &entries[..1], NOW + NS)
        .unwrap();
    assert_eq!(f.stored(owner).unwrap(), before);
    assert_eq!(f.device(owner).version, version);
    assert_eq!(f.changes(owner).len(), changes);

    // Removing the final address changes only the owner role, even with a
    // pending pack. It records exactly one operator change and version step.
    f.store
        .replace_dai_shared_ips(CUSTOMER, 2, &[], NOW + 2 * NS)
        .unwrap();
    let mut without_role = before;
    without_role.roles.clear();
    assert_eq!(f.stored(owner).unwrap(), without_role);
    assert_eq!(f.device(owner).version, version + 1);
    assert_eq!(f.changes(owner).len(), changes + 1);
    assert_eq!(
        f.latest_change(owner),
        (
            ChangeSource::Operator,
            vec!["classification.roles".to_string()]
        )
    );
    f.store
        .recompute_dai_customer(CUSTOMER, NOW + 3 * NS)
        .unwrap();
    assert_eq!(f.values(owner), "- - - - Globex:low");
    let (source, fields) = f.latest_change(owner);
    assert!(matches!(source, ChangeSource::RuleRecompute { .. }));
    assert_eq!(fields, ["classification.vendor"]);
}

#[test]
fn owned_addresses_change_roles_once_and_a_split_keeps_the_original_owner() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let owner = f.import_rows(&[row("gateway", &[acme(1), acme(2)])])[0];
    let before = f.device(owner).version;
    let entries: Vec<_> = [ADDR, "10.0.0.2"]
        .map(|addr| DaiSharedIpEntry {
            site: site.clone(),
            ip: ip(addr),
            memo: String::new(),
            owner_device: Some(owner),
        })
        .into();
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &entries, NOW)
        .unwrap();
    assert_eq!(f.device(owner).version, before + 1);
    assert_eq!(
        f.latest_change(owner),
        (
            ChangeSource::Operator,
            vec!["classification.roles".to_string()]
        )
    );
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &entries[..1], NOW + NS)
        .unwrap();
    assert_eq!(f.device(owner).version, before + 1);
    let child = f
        .dai()
        .split_device(
            CUSTOMER,
            owner,
            &[DaiIdentifier {
                kind: DaiIdentifierKind::Mac,
                value: id(acme(2)).value,
            }],
            &(NOW + 2 * NS),
        )
        .unwrap();
    assert_eq!(f.stored(child).unwrap().roles, Vec::new());
    assert_eq!(
        f.stored(owner).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].owner_device,
        Some(owner)
    );
    let after_split = f.device(owner).version;
    f.store
        .replace_dai_shared_ips(CUSTOMER, 2, &[], NOW + 3 * NS)
        .unwrap();
    assert_eq!(f.device(owner).version, after_split + 1);
    assert_eq!(
        f.latest_change(owner),
        (
            ChangeSource::Operator,
            vec!["classification.roles".to_string()]
        )
    );
}

#[test]
fn merge_racing_a_replacement_resolves_the_absorbed_owner() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    observe(&f.store, &ack_at(NOON, "10.0.0.2", acme(2)), NOON, NOW);
    let (survivor, absorbed) = (f.holder(acme(1)), f.holder(acme(2)));
    let store = Rc::clone(&f.store);
    set_before_operation_commit_hook(Box::new(move |_| {
        store
            .replace_dai_shared_ips(
                CUSTOMER,
                0,
                &[DaiSharedIpEntry {
                    site,
                    ip: ip(ADDR),
                    memo: String::new(),
                    owner_device: Some(absorbed),
                }],
                NOW,
            )
            .unwrap();
    }));
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[absorbed],
            &crate::DaiDeviceContextEdit::default(),
            &NOW,
        )
        .unwrap();
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].owner_device,
        Some(survivor)
    );
    assert_eq!(
        f.stored(survivor).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
    f.assert_current(survivor);
}

#[test]
fn merge_racing_a_second_owned_address_transfers_both_stored_owners() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    // Create devices without bindings so binding replay cannot mask the race
    // through an unrelated settings or address-state conflict.
    let [survivor, absorbed] = f
        .dai()
        .write(|txn| {
            let mut edits = super::super::super::device::DeviceEdits::default();
            let devices = [acme(1), acme(2)].map(|mac| edits.create(&id(mac), NOON).0);
            edits.flush(
                &f.dai(),
                txn,
                CUSTOMER,
                ChangeSource::Operator,
                NOW,
                &super::super::super::classify::Classifier::new(NOW),
            )?;
            Ok(devices)
        })
        .unwrap();
    declare(&f, Some(absorbed), NOW);
    let owner_version = f.device(absorbed).version;
    let store = Rc::clone(&f.store);
    super::super::super::operator::set_merge_shared_ips_scanned_hook(Box::new(move |_| {
        let entries = [ADDR, "10.0.0.3"].map(|addr| DaiSharedIpEntry {
            site: site.clone(),
            ip: ip(addr),
            memo: String::new(),
            owner_device: Some(absorbed),
        });
        store
            .replace_dai_shared_ips(CUSTOMER, 1, &entries, NOW + NS)
            .unwrap();
        // Adding a second address leaves the existing owner's role unchanged,
        // so the merge cannot rely on a conflicting device-row write.
        assert_eq!(
            store
                .dai_device(CUSTOMER, absorbed, NOW + NS)
                .unwrap()
                .unwrap()
                .version,
            owner_version
        );
    }));
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[absorbed],
            &crate::DaiDeviceContextEdit::default(),
            &(NOW + 2 * NS),
        )
        .unwrap();
    let shared = f.store.dai_shared_ips(CUSTOMER).unwrap();
    assert_eq!(shared.revision, 2);
    assert_eq!(shared.entries.len(), 2);
    for entry in &shared.entries {
        let key = super::super::super::device::address_key(CUSTOMER, &entry.site, entry.ip);
        let dai = f.dai();
        let stored: super::super::super::shared_ip::SharedIpRow = dai
            .read(|txn| Dai::get_row(txn, &dai.shared_ips, &key))
            .unwrap()
            .unwrap();
        assert_eq!(stored.owner_device, Some(survivor));
        let answer = f
            .store
            .dai_resolve(
                CUSTOMER,
                &[DaiResolveItem {
                    site: Some(entry.site.clone()),
                    sensors: vec![],
                    ip: entry.ip,
                    when: DaiResolveWhen::At(NOON),
                }],
                crate::DaiResolveOptions {
                    with_explanation: false,
                    ..Default::default()
                },
                NOW + 2 * NS,
            )
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(answer.owner_device, Some(survivor));
    }
    assert_eq!(
        f.stored(survivor).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
    f.assert_current(survivor);
}

#[test]
fn candidates_and_daily_sets_survive_backup_and_online_restore() {
    let f = diverse();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    let expected = candidates(&f);
    let daily = f.rows(super::super::super::super::DAI_IP_OS_FAMILIES);
    let Fixture {
        store,
        _permit,
        dirs: _dirs,
    } = f;
    let store = std::sync::Arc::new(std::sync::RwLock::new(Rc::try_unwrap(store).ok().unwrap()));
    crate::backup::create(&store, true, 2).unwrap();
    store
        .read()
        .unwrap()
        .delete_dai_customer(CUSTOMER, &[])
        .unwrap();
    assert_eq!(
        store
            .read()
            .unwrap()
            .dai_shared_ip_candidates(CUSTOMER, true)
            .unwrap(),
        Vec::new()
    );
    {
        let guard = store.read().unwrap();
        let dai = guard.dai();
        assert_eq!(
            dai.read(|txn| Dai::scan(&dai.ip_os_families, txn, &customer_key(CUSTOMER)))
                .unwrap(),
            Vec::new()
        );
    }
    store.write().unwrap().restore_from_backup(1).unwrap();
    assert_eq!(
        store
            .read()
            .unwrap()
            .dai_shared_ip_candidates(CUSTOMER, true)
            .unwrap(),
        expected
    );
    let guard = store.read().unwrap();
    let dai = guard.dai();
    assert_eq!(
        dai.read(|txn| Dai::scan(&dai.ip_os_families, txn, &customer_key(CUSTOMER)))
            .unwrap(),
        daily
    );
}

#[test]
fn candidates_are_ordered_and_removed_sites_are_omitted() {
    let f = diverse();
    let first_site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let second_site = f
        .dai()
        .create_site(CUSTOMER, "other", &[], &[], &NOW)
        .unwrap();
    for (site, addr, time) in [
        (&first_site, ADDR, NOON),
        (&second_site, ADDR, NOON + DAY_NS),
        (&first_site, "10.0.0.2", NOON),
    ] {
        for window in 1..=3 {
            let mut body = syn(window);
            if let Body::SynFingerprint { ip: target, .. } = &mut body {
                *target = ip(addr);
            }
            f.dai()
                .write(|txn| {
                    f.dai().count_ip_os(
                        txn,
                        CUSTOMER,
                        site,
                        &body,
                        time,
                        &super::super::super::classify::Classifier::new(NOW),
                    )
                })
                .unwrap();
        }
    }
    let listed = candidates(&f);
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].site, second_site);
    assert_eq!((listed[1].ip, listed[2].ip), (ip(ADDR), ip("10.0.0.2")));
    f.dai().remove_site(CUSTOMER, &second_site, &NOW).unwrap();
    assert_eq!(candidates(&f).len(), 2);
}

#[test]
fn syn_receipt_filter_applies_at_receipt_and_not_at_application() {
    for initially_enabled in [false, true] {
        let f = diverse();
        if initially_enabled {
            f.update_settings(|settings| settings.observation_kinds.push(Kind::SynFingerprint));
        }
        f.store.dai_cursors(&[A.to_string()], NOW).unwrap();
        let batch = DaiObservationBatch {
            restore_generation: f.store.dai_restore_generation().unwrap(),
            config_epoch: f.store.dai_sensor_config_epoch(A).unwrap(),
            network_digest: dai_network_digest(None).unwrap().digest,
            sensor: A.to_string(),
            kind: Kind::SynFingerprint,
            slot_start: NOON,
            slot_len_secs: 300,
            send_id: 1,
            part: 0,
            part_count: 1,
            observations: (1..=3)
                .map(|window| DaiObservation {
                    first_seen: NOON,
                    last_seen: NOON,
                    count: 1,
                    body: syn(window),
                    channel: None,
                })
                .collect(),
            last_record_time: None,
            late_slots: vec![],
            reextract_mark: None,
            lost_before: None,
            counted_from: NOON,
        };
        f.store.store_dai_observations(&batch, NOW).unwrap();
        f.update_settings(|settings| {
            settings
                .observation_kinds
                .retain(|kind| *kind != Kind::SynFingerprint);
        });
        f.apply_all();
        assert_eq!(candidates(&f).len(), usize::from(initially_enabled));
    }
}

#[test]
fn owner_changes_update_both_devices_and_resolve_name_and_clear_missing_owners() {
    let f = setup();
    f.store.ensure_default_site(CUSTOMER).unwrap();
    let devices = f.import_rows(&[
        row("first", &[]),
        DaiImportRow {
            name: Some("gateway".into()),
            ..row("second", &[])
        },
    ]);
    let (first, second) = (devices[0], devices[1]);
    declare(&f, Some(first), NOW);
    let version = f.device(first).version;
    declare(&f, Some(second), NOW + NS);
    assert_eq!(f.device(first).version, version + 1);
    assert_eq!(f.stored(first).unwrap().roles, Vec::new());
    assert_eq!(
        f.stored(second).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: vec![],
                ip: ip(ADDR),
                when: DaiResolveWhen::At(NOON),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW + NS,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert_eq!(answer.owner_device_name.as_deref(), Some("gateway"));
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].declared_at,
        NOW
    );
    let foreign = f
        .dai()
        .import_devices(OTHER, &[row("foreign", &[])], &NOW)
        .unwrap();
    let DaiImportOutcome::Created { device: foreign } = foreign[0] else {
        panic!("new device");
    };
    let revision = f.store.dai_shared_ips(CUSTOMER).unwrap().revision;
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let error = f
        .store
        .replace_dai_shared_ips(
            CUSTOMER,
            revision,
            &[DaiSharedIpEntry {
                site,
                ip: ip(ADDR),
                memo: String::new(),
                owner_device: Some(foreign),
            }],
            NOW,
        )
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<DaiConfigError>(),
        Some(DaiConfigError::UnknownSharedIpOwner { .. })
    ));
    f.dai()
        .write(|txn| Dai::delete_row(txn, &f.dai().devices, &device_key(CUSTOMER, second)))
        .unwrap();
    assert_eq!(
        f.store.dai_shared_ips(CUSTOMER).unwrap().entries[0].owner_device,
        None
    );
    let answer = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[DaiResolveItem {
                site: None,
                sensors: vec![],
                ip: ip(ADDR),
                when: DaiResolveWhen::At(NOON),
            }],
            crate::DaiResolveOptions {
                with_explanation: false,
                ..Default::default()
            },
            NOW + NS,
        )
        .unwrap()
        .pop()
        .unwrap()
        .unwrap();
    assert!(answer.owner_device.is_none() && answer.owner_device_name.is_none());
}

#[test]
fn retention_racing_a_new_candidate_date_keeps_the_new_date() {
    let f = diverse();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    let later = NOON + 31 * DAY_NS;
    for window in 1..=2 {
        observe(&f.store, &syn(window), later, later);
    }
    set_before_apply_commit_hook(Box::new(move |db| {
        open_dai(db).retain_shared_candidates(later).unwrap();
    }));
    observe(&f.store, &syn(3), later, later);
    assert_eq!(candidates(&f).len(), 1);
    assert_eq!(candidates(&f)[0].last_date, later.div_euclid(DAY_NS));
}

#[test]
fn recompute_racing_owner_replacement_keeps_the_role_and_preview_counts_it() {
    let f = classified();
    let device = f.import_rows(&[row("gateway", &[])])[0];
    apply_pack(&f.store, "20261219.1", |_| {});
    let store = Rc::clone(&f.store);
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    super::super::super::recompute::set_before_progress_hook(Box::new(move |_| {
        store
            .replace_dai_shared_ips(
                CUSTOMER,
                0,
                &[DaiSharedIpEntry {
                    site,
                    ip: ip(ADDR),
                    memo: String::new(),
                    owner_device: Some(device),
                }],
                NOW,
            )
            .unwrap();
    }));
    f.finish_recompute();
    assert_eq!(
        f.stored(device).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
    let mut pack = test_pack();
    pack.manifest.version = "20261220.1".parse().unwrap();
    f.store
        .stage_classification_pack(&NewClassificationPack {
            pack: &pack,
            archive: b"",
            archive_sha256: [0; 32],
            origin: ClassificationPackOrigin::Bundled,
            fetched_url: None,
            received_at: jiff::Timestamp::UNIX_EPOCH,
        })
        .unwrap();
    assert_eq!(
        f.store
            .preview_classification_pack("20261220.1".parse().unwrap(), CUSTOMER, NOW)
            .unwrap(),
        0
    );
    f.assert_current(device);
}

#[test]
fn bound_syn_counts_and_pack_recompute_does_not_re_evaluate_daily_sets() {
    let f = diverse();
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON + NS, NOW);
    }
    assert_eq!(candidates(&f)[0].os_families.len(), 3);
    let daily = f.rows(super::super::super::super::DAI_IP_OS_FAMILIES);
    let raised = candidates(&f);
    apply_pack(&f.store, "20261219.1", |pack| pack.syn.clear());
    f.finish_recompute();
    assert_eq!(
        f.rows(super::super::super::super::DAI_IP_OS_FAMILIES),
        daily
    );
    assert_eq!(candidates(&f), raised);
}

#[test]
fn low_user_agents_do_not_count_and_syn_os_names_supply_families() {
    let f = diverse();
    apply_pack(&f.store, "20261219.1", |pack| {
        diversity_pack(pack);
        for rule in &mut pack.ua_map {
            rule.grade = DaiConfidence::Low;
        }
        pack.syn[1].result =
            serde_json::from_value(serde_json::json!({"os_name": "Ubuntu"})).unwrap();
    });
    observe(
        &f.store,
        &Body::SoftwareString {
            ip: ip(ADDR),
            side: DaiSide::Client,
            source: DaiSoftwareSource::HttpUserAgent,
            text: "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0".into(),
        },
        NOON,
        NOW,
    );
    assert_eq!(f.count(super::super::super::super::DAI_IP_OS_FAMILIES), 0);
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    assert!(candidates(&f)[0].os_families.contains(&DaiOsFamily::Linux));
}

#[test]
fn declaration_drops_dismissed_candidates_and_does_not_update_daily_sets() {
    let f = diverse();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    f.store
        .dismiss_dai_shared_ip_candidate(CUSTOMER, &site, ip(ADDR), NOW)
        .unwrap();
    let daily = f.rows(super::super::super::super::DAI_IP_OS_FAMILIES);
    declare(&f, None, NOW);
    assert_eq!(candidates(&f), Vec::new());
    observe(&f.store, &syn(4), NOON, NOW);
    assert_eq!(
        f.rows(super::super::super::super::DAI_IP_OS_FAMILIES),
        daily
    );
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], NOW + NS)
        .unwrap();
    observe(&f.store, &syn(1), NOON, NOW + NS);
    assert_eq!(candidates(&f)[0].os_families.len(), 3);
}

#[test]
fn merging_two_owners_keeps_one_role_on_the_survivor() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    observe(&f.store, &ack(NOON, acme(1)), NOON, NOW);
    observe(&f.store, &ack_at(NOON, "10.0.0.2", acme(2)), NOON, NOW);
    let (survivor, absorbed) = (f.holder(acme(1)), f.holder(acme(2)));
    let entries = [
        DaiSharedIpEntry {
            site: site.clone(),
            ip: ip(ADDR),
            memo: String::new(),
            owner_device: Some(survivor),
        },
        DaiSharedIpEntry {
            site,
            ip: ip("10.0.0.2"),
            memo: String::new(),
            owner_device: Some(absorbed),
        },
    ];
    f.store
        .replace_dai_shared_ips(CUSTOMER, 0, &entries, NOW)
        .unwrap();
    f.dai()
        .merge_devices(
            CUSTOMER,
            survivor,
            &[absorbed],
            &crate::DaiDeviceContextEdit::default(),
            &(NOW + NS),
        )
        .unwrap();
    let shared = f.store.dai_shared_ips(CUSTOMER).unwrap();
    assert_eq!(shared.revision, 1);
    assert!(
        shared
            .entries
            .iter()
            .all(|entry| entry.owner_device == Some(survivor))
    );
    assert_eq!(f.stored(survivor).unwrap().roles.len(), 1);
    assert_eq!(
        f.stored(survivor).unwrap().roles[0].role,
        DaiDeviceRole::SharedIpOwner
    );
}

#[test]
fn retention_rechecks_an_old_candidate_after_a_concurrent_dismissal() {
    let f = diverse();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    for window in 1..=3 {
        observe(&f.store, &syn(window), NOON, NOW);
    }
    let dismissed = NOW + 400 * DAY_NS;
    super::super::super::shared_candidate::set_candidate_read_hook(Box::new(move |db| {
        open_dai(db)
            .dismiss_shared_candidate(CUSTOMER, &site, ip(ADDR), dismissed)
            .unwrap();
    }));
    f.dai().retain_shared_candidates(dismissed).unwrap();
    let remaining = candidates(&f);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].state, DaiSharedIpCandidateState::Dismissed);
    assert_eq!(remaining[0].dismissed_at, Some(dismissed));
    f.store
        .apply_dai_retention(dismissed + 365 * DAY_NS)
        .unwrap();
    assert_eq!(candidates(&f), remaining);
    f.store
        .apply_dai_retention(dismissed + 365 * DAY_NS + 1)
        .unwrap();
    assert_eq!(candidates(&f), Vec::new());
}
