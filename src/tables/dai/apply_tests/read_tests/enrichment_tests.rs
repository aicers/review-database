use super::*;
use crate::tables::dai::{
    account::{
        AccountEvidenceSource, AccountKind, AccountRow, AccountScope, KindSource,
        account_evidence_key, account_key,
    },
    netbios::AccountAliasRow,
    radius::{RadiusAccountRow, device_account_key},
    resolve::set_index_read_hook,
};
use crate::{DaiAccountEvidenceSource as Source, DaiResolveOptions};

pub(super) const OPTIONS: DaiResolveOptions = DaiResolveOptions {
    with_explanation: true,
    with_accounts: true,
    with_past_ips: true,
};

pub(super) fn account(f: &Fixture, n: u128) -> Uuid {
    let id = Uuid::from_u128(n);
    let name = format!("user{n}@EXAMPLE");
    f.put(
        super::super::super::super::DAI_ACCOUNTS,
        &account_key(CUSTOMER, id),
        &AccountRow {
            name: name.clone(),
            name_part: format!("user{n}"),
            realm_form: true,
            forms: vec![name],
            kind: if n == 2 {
                AccountKind::Service
            } else if n == 3 {
                AccountKind::Machine
            } else {
                AccountKind::User
            },
            kind_source: KindSource::Operator,
            operator_privilege: (n == 2).then_some(true),
            memberships: BTreeSet::new(),
            last_change: None,
            machine_device: None,
            first_seen: NOON,
            last_seen: NOON,
            revision: 1,
            scope: AccountScope::Domain,
        },
    );
    id
}
pub(super) fn evidence(
    f: &Fixture,
    site: &str,
    addr: IpAddr,
    time: i64,
    id: Uuid,
    source: AccountEvidenceSource,
) {
    f.put(
        super::super::super::super::DAI_ACCOUNT_EVIDENCE,
        &account_evidence_key(CUSTOMER, (site, addr), time, id, source),
        &(),
    );
}
pub(super) fn radius(
    f: &Fixture,
    site: &str,
    addr: IpAddr,
    device: Option<Uuid>,
    start: i64,
    end: i64,
    id: Uuid,
) {
    let row = RadiusAccountRow {
        end: Some(end),
        account: id,
        end_estimated: false,
        session: vec![],
        last: end,
        inactivity: HOUR,
        device,
        mac: None,
        endpoint: None,
        nas_id: String::new(),
        nas_port: 0,
        nas_port_id: String::new(),
    };
    match device {
        Some(device) => f.put(
            super::super::super::super::DAI_DEVICE_ACCOUNTS,
            &device_account_key(CUSTOMER, device, start, id),
            &row,
        ),
        None => f.put(
            super::super::super::super::DAI_ACCOUNT_BINDINGS,
            &binding_key(CUSTOMER, site, addr, start),
            &row,
        ),
    }
}
fn resolve(f: &Fixture, items: &[DaiResolveItem]) -> Vec<DaiResolveAnswer> {
    f.store
        .dai_resolve(CUSTOMER, items, OPTIONS, NOW)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect()
}
fn seed(
    f: &Fixture,
    site: &str,
    addr: IpAddr,
    start: i64,
    end: i64,
    device: Uuid,
    template: &BindingRow,
) {
    let mut row = template.clone();
    row.device = device;
    row.end = Some(end);
    f.put(
        super::super::super::super::DAI_BINDINGS,
        &binding_key(CUSTOMER, site, addr, start),
        &row,
    );
    f.put(
        super::super::super::super::DAI_DEVICE_BINDINGS,
        &device_binding_key(CUSTOMER, device, site, addr, start),
        &(),
    );
}

#[test]
fn accounts_sources_boundaries_aliases_and_flags() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let template = f.binding("10.0.0.9", NOON);
    seed(&f, &site, addr, NOON - 12 * HOUR, NOON, device, &template);
    let ids: Vec<_> = (1..=9).map(|n| account(&f, n)).collect();
    radius(&f, &site, addr, None, NOON, NOW, ids[0]);
    radius(&f, &site, addr, Some(device), NOON, NOW, ids[1]);
    radius(&f, &site, addr, None, NOON - HOUR, NOON, ids[7]);
    for (time, id) in [
        (NOON - 9 * HOUR, ids[2]),
        (NOON - 11 * HOUR, ids[3]),
        (NOON + 1, ids[4]),
        (NOON - 10 * HOUR, ids[5]),
    ] {
        evidence(&f, &site, addr, time, id, AccountEvidenceSource::Kerberos);
    }
    let old = Uuid::from_u128(100);
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &account_key(CUSTOMER, old),
        &AccountAliasRow {
            current: ids[0],
            changed: NOON,
        },
    );
    evidence(&f, &site, addr, NOON, old, AccountEvidenceSource::Ntlm);
    let item = at(Some(&site), "10.0.0.9", NOON);
    let mut answers = resolve(&f, &[item.clone(), item.clone()]);
    assert_eq!(answers[0], answers[1]);
    let result = answers.remove(0);
    let rows = result.accounts.as_ref().unwrap();
    assert_eq!(
        rows.iter().map(|r| r.account).collect::<Vec<_>>(),
        vec![ids[0], ids[1], ids[2], ids[5]]
    );
    assert_eq!(
        rows[0].evidence_sources,
        vec![Source::RadiusSession, Source::Ntlm]
    );
    assert_eq!(rows[1].name, "user2@EXAMPLE");
    assert!(rows[1].privileged);
    assert_eq!(rows[1].kind, crate::DaiAccountKind::Service);
    assert_eq!(rows[2].kind, crate::DaiAccountKind::Machine);
    assert!(!result.multi_site);
    let mut off = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[item],
            DaiResolveOptions {
                with_explanation: true,
                ..Default::default()
            },
            NOW,
        )
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(off.accounts, None);
    assert_eq!(off.past_ips, None);
    off.accounts = result.accounts.clone();
    off.past_ips = result.past_ips.clone();
    assert_eq!(off, result);
}

#[test]
#[allow(clippy::too_many_lines)]
fn index_filtering_windows_fixed_ip_and_shared_subjects() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let template = f.binding("10.0.0.9", NOON);
    let one = account(&f, 1);
    let two = account(&f, 2);
    let three = account(&f, 3);
    seed(
        &f,
        &site,
        addr,
        NOON - 2 * HOUR,
        NOON - HOUR,
        Uuid::from_u128(999),
        &template,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON - 3 * HOUR,
        one,
        AccountEvidenceSource::Kerberos,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON - 90 * MINUTE,
        two,
        AccountEvidenceSource::Ntlm,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON + MINUTE,
        three,
        AccountEvidenceSource::Ntlm,
    );
    let rows = resolve(&f, &[at(Some(&site), "10.0.0.9", NOON - 30 * MINUTE)]);
    assert_eq!(
        rows[0]
            .accounts
            .as_ref()
            .unwrap()
            .iter()
            .map(|r| r.account)
            .collect::<Vec<_>>(),
        vec![one]
    );
    f.put(
        super::super::super::super::DAI_FIXED_IPS,
        &address_key(CUSTOMER, &site, addr),
        &device,
    );
    assert_none(
        resolve(&f, &[at(Some(&site), "10.0.0.9", NOON - 30 * MINUTE)])[0]
            .accounts
            .as_ref()
            .unwrap(),
    );
    assert_eq!(
        resolve(&f, &[window(Some(&site), "10.0.0.9", NOON, NOON + MINUTE)])[0]
            .accounts
            .as_ref()
            .unwrap()[0]
            .account,
        three
    );
    let ambiguous = resolve(
        &f,
        &[window(Some(&site), "10.0.0.9", NOON - 90 * MINUTE, NOON)],
    )
    .remove(0);
    assert_eq!(ambiguous.kind, DaiSubjectKind::Ambiguous);
    assert_eq!(ambiguous.accounts, Some(vec![]));
    assert_eq!(ambiguous.past_ips, Some(vec![]));
    radius(&f, &site, addr, None, NOON, NOW, one);
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                site: site.clone(),
                ip: addr,
                owner_device: None,
                memo: String::new(),
            }],
            NOW,
        )
        .unwrap();
    let result = resolve(&f, &[at(Some(&site), "10.0.0.9", NOON + MINUTE)]).remove(0);
    assert_eq!(
        result.accounts.unwrap()[0].evidence_sources,
        vec![Source::RadiusSession]
    );
    assert_none(&result.past_ips.unwrap());
}

fn counting_hook(count: Rc<Cell<usize>>) -> TestHook {
    Box::new(move |_| {
        count.set(count.get() + 1);
        set_index_read_hook(counting_hook(count));
    })
}

#[test]
fn index_counts_current_listable_accounts_stops_and_caches() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    let ids: Vec<_> = (1..=20).map(|n| account(&f, n)).collect();
    for (i, id) in ids.iter().enumerate() {
        evidence(
            &f,
            &site,
            addr,
            NOON - i64::try_from(i).unwrap() * NS,
            *id,
            AccountEvidenceSource::Kerberos,
        );
    }
    // Aliases and missing rows must not spend the distinct-account budget.
    let old = Uuid::from_u128(100);
    f.put(
        super::super::super::super::DAI_ACCOUNT_ALIASES,
        &account_key(CUSTOMER, old),
        &AccountAliasRow {
            current: ids[0],
            changed: NOON,
        },
    );
    evidence(&f, &site, addr, NOON + NS, old, AccountEvidenceSource::Ntlm);
    evidence(
        &f,
        &site,
        addr,
        NOON + 2 * NS,
        Uuid::from_u128(900),
        AccountEvidenceSource::Ntlm,
    );
    // This invalid key is older than the one that ends the read, after that of the
    // 16th distinct listable account.
    f.db()
        .put_cf(
            f.db()
                .cf_handle(super::super::super::super::DAI_ACCOUNT_EVIDENCE)
                .unwrap(),
            [
                account_evidence_key(
                    CUSTOMER,
                    (&site, addr),
                    NOON - 17 * NS,
                    ids[17],
                    AccountEvidenceSource::Ntlm,
                ),
                vec![0],
            ]
            .concat(),
            [],
        )
        .unwrap();
    let count = Rc::new(Cell::new(0));
    set_index_read_hook(counting_hook(Rc::clone(&count)));
    let item = at(Some(&site), "10.0.0.9", NOON + 2 * NS);
    let rows = resolve(&f, &[item.clone(), item]);
    assert_eq!(count.get(), 1);
    assert_eq!(rows[0], rows[1]);
    let accounts = rows[0].accounts.as_ref().unwrap();
    assert_eq!(accounts.len(), 16);
    assert_eq!(
        accounts.iter().map(|r| r.account).collect::<Vec<_>>(),
        ids[..16]
    );
    assert_eq!(
        accounts[0].evidence_sources,
        vec![Source::Kerberos, Source::Ntlm]
    );
}

#[test]
fn past_ips_clipping_order_limit_shared_and_gap() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let template = f.binding("10.0.0.9", NOON);
    let since = NOON - 14 * 24 * HOUR;
    seed(
        &f,
        &site,
        ip("10.0.0.1"),
        since - HOUR,
        since,
        device,
        &template,
    );
    f.applied(
        A,
        &Lease {
            secs: Some(20 * 86_400),
            ..Lease::ack(since - HOUR, "10.0.0.2", 9)
        },
    );
    seed(&f, &site, ip("10.0.0.3"), NOON, NOW, device, &template);
    seed(
        &f,
        "other-site",
        ip("10.0.0.9"),
        NOON - HOUR,
        NOON,
        device,
        &template,
    );
    let item = at(Some(&site), "10.0.0.9", NOON);
    let baseline = resolve(&f, std::slice::from_ref(&item)).remove(0);
    let rows = baseline.past_ips.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].site, "other-site");
    assert_eq!(rows[1].start, since);
    assert_eq!(rows[1].end, NOON);
    let window_result = resolve(&f, &[window(Some(&site), "10.0.0.9", NOON, NOON + NS)]).remove(0);
    assert_eq!(window_result.past_ips.unwrap(), rows);
    f.store
        .replace_dai_shared_ips(
            CUSTOMER,
            0,
            &[DaiSharedIpEntry {
                site: site.clone(),
                ip: ip("10.0.0.2"),
                owner_device: None,
                memo: String::new(),
            }],
            NOW,
        )
        .unwrap();
    assert_eq!(
        resolve(&f, std::slice::from_ref(&item))[0]
            .past_ips
            .as_ref()
            .unwrap()
            .len(),
        1
    );
    f.store
        .replace_dai_shared_ips(CUSTOMER, 1, &[], NOW)
        .unwrap();
    assert_eq!(
        resolve(&f, std::slice::from_ref(&item))[0]
            .past_ips
            .as_ref()
            .unwrap()
            .len(),
        2
    );
    for n in 1..=70_u8 {
        seed(
            &f,
            &site,
            IpAddr::from([10, 1, 0, n]),
            NOON - HOUR,
            NOON - i64::from(n) * NS,
            device,
            &template,
        );
    }
    let result = resolve(&f, std::slice::from_ref(&item)).remove(0);
    let rows = result.past_ips.unwrap();
    assert_eq!(rows.len(), 64);
    assert!(rows.windows(2).all(|r| r[0].end >= r[1].end));
    collecting(&f, A, NOW);
    set_resolver_point(&f, A, Some(NOON - NS));
    let gap = resolve(&f, &[item]).remove(0);
    assert_eq!(gap.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(gap.past_ips.unwrap(), rows);
    let ip_gap = resolve(&f, &[at(Some(&site), "10.99.0.1", NOON)]).remove(0);
    assert_none(&ip_gap.past_ips.unwrap());
}

#[test]
fn resolve_explains_new_binding_kinds_and_multi_site() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let template = f.binding("10.0.0.9", NOON);
    for kind in [Kind::ArpPair, Kind::RadiusSession, Kind::Dhcpv6Lease] {
        let mut row = template.clone();
        row.evidence_kind = kind_number(kind);
        seed(&f, &site, ip("10.0.0.9"), NOON, NOW, device, &row);
        let result = resolve(&f, &[at(Some(&site), "10.0.0.9", NOON)]).remove(0);
        assert_eq!(
            result.evidence_sources,
            vec![DaiEvidenceSource::Observation(kind)]
        );
        assert_eq!(
            result.explanation.unwrap().bindings[0].evidence_kind,
            Some(kind)
        );
    }
    f.dai()
        .create_site(CUSTOMER, "east", &[B.to_string()], &[], &NOON)
        .unwrap();
    for options in [OPTIONS, DaiResolveOptions::default()] {
        let result = f
            .store
            .dai_resolve(CUSTOMER, &[at(Some(&site), "10.0.0.9", NOON)], options, NOW)
            .unwrap()
            .remove(0)
            .unwrap();
        assert!(result.multi_site);
    }
}

/// Returns a store with the rows that the answers for `count` items are made of, each
/// with 100 account evidence rows and 19 past IPs, and those items.
fn items_with_accounts_and_past_ips(
    count: u16,
    permit: DbGuard<'static>,
) -> (Fixture, Vec<DaiResolveItem>) {
    let f = setup_with_permit(permit);
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let template = f.binding("10.0.0.9", NOON);
    let accounts: Vec<_> = (1..=100).map(|n| account(&f, n)).collect();
    let mut items = Vec::new();
    for n in 0..count {
        let device = Uuid::from_u128(10000 + u128::from(n));
        let [high, low] = n.to_be_bytes();
        let addr = IpAddr::from([10, 2, high, low]);
        for j in 0..20_u8 {
            let other = if j == 0 {
                addr
            } else {
                IpAddr::V6(std::net::Ipv6Addr::from(
                    0xfd00_0000_0000_0000_0000_0000_0000_0000_u128
                        + u128::from(n) * 256
                        + u128::from(j),
                ))
            };
            seed(&f, &site, other, NOON - HOUR, NOW, device, &template);
        }
        for (i, id) in accounts.iter().enumerate() {
            evidence(
                &f,
                &site,
                addr,
                NOON - i64::try_from(i).unwrap() * NS,
                *id,
                AccountEvidenceSource::Kerberos,
            );
        }
        items.push(DaiResolveItem {
            site: Some(site.clone()),
            sensors: vec![],
            channels: Vec::new(),
            ip: addr,
            when: DaiResolveWhen::At(NOON),
        });
    }
    (f, items)
}

/// Ten times the stored rows leave the time for the same items as it is, unless a read
/// goes through the rows of all items for each of them, which takes about ten times as
/// long. The two stores are timed in turn, so that a slow machine slows both.
#[test]
#[cfg_attr(coverage, ignore)]
fn resolve_with_accounts_and_past_ips_does_not_slow_with_the_rows_of_other_items() {
    const ITEMS: u16 = 100;
    const MAX_RATIO: f64 = 3.0;
    const ROUNDS: usize = 5;

    let [few_permit, many_permit] = crate::test::acquire_db_permits();
    let few = items_with_accounts_and_past_ips(ITEMS, few_permit);
    let many = items_with_accounts_and_past_ips(10 * ITEMS, many_permit);
    let resolved = |f: &Fixture, items: &[DaiResolveItem]| {
        let options = DaiResolveOptions {
            with_explanation: false,
            ..OPTIONS
        };
        let start = std::time::Instant::now();
        let results = f.store.dai_resolve(CUSTOMER, items, options, NOW).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(results.len(), items.len());
        for result in results {
            let result = result.unwrap();
            assert_eq!(result.accounts.unwrap().len(), 16);
            assert_eq!(result.past_ips.unwrap().len(), 19);
        }
        elapsed
    };
    let mut best = [std::time::Duration::MAX; 2];
    for _ in 0..ROUNDS {
        for (best, (f, items)) in best.iter_mut().zip([&few, &many]) {
            *best = resolved(f, &items[..usize::from(ITEMS)]).min(*best);
        }
    }
    let ratio = best[1].as_secs_f64() / best[0].as_secs_f64();
    println!("{best:?}: {ratio:.2}");
    assert!(ratio < MAX_RATIO, "{best:?}: {ratio:.2}");

    resolved(&many.0, &many.1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn account_window_inclusive_index_exclusive_radius_and_gap_rules() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let template = f.binding("10.0.0.9", NOON);
    let old_device = Uuid::from_u128(800);
    f.put(
        super::super::super::super::DAI_DEVICE_ALIASES,
        &alias_key(CUSTOMER, old_device),
        &AliasRow {
            current: device,
            time: NOON,
            reason: AliasReason::Merged,
        },
    );
    seed(
        &f,
        &site,
        addr,
        NOON - 11 * HOUR,
        NOON,
        old_device,
        &template,
    );
    let ids: Vec<_> = (1..=7).map(|n| account(&f, n)).collect();
    evidence(
        &f,
        &site,
        addr,
        NOON - 10 * HOUR,
        ids[0],
        AccountEvidenceSource::Kerberos,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON - 10 * HOUR - NS,
        ids[1],
        AccountEvidenceSource::Ntlm,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON + HOUR,
        ids[2],
        AccountEvidenceSource::Ntlm,
    );
    evidence(
        &f,
        &site,
        addr,
        NOON + HOUR + NS,
        ids[3],
        AccountEvidenceSource::Ntlm,
    );
    radius(&f, &site, addr, Some(device), NOON - HOUR, NOON, ids[4]);
    radius(
        &f,
        &site,
        addr,
        Some(device),
        NOON + HOUR,
        NOON + 2 * HOUR,
        ids[5],
    );
    radius(&f, &site, addr, None, NOON + HOUR, NOON + 2 * HOUR, ids[6]);
    let item = window(Some(&site), "10.0.0.9", NOON, NOON + HOUR);
    let result = resolve(&f, std::slice::from_ref(&item)).remove(0);
    assert_eq!(
        result
            .accounts
            .as_ref()
            .unwrap()
            .iter()
            .map(|r| r.account)
            .collect::<Vec<_>>(),
        vec![ids[2], ids[5], ids[6], ids[0]]
    );
    collecting(&f, A, NOW);
    set_resolver_point(&f, A, Some(NOON - NS));
    let gap = resolve(&f, &[item]).remove(0);
    assert_eq!(gap.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(gap.accounts, result.accounts);
    // The same RADIUS session must not appear for a different IP subject.
    let ip_result = resolve(&f, &[window(Some(&site), "10.0.0.8", NOON, NOON + HOUR)]).remove(0);
    assert_none(&ip_result.accounts.unwrap());
    let count = Rc::new(Cell::new(0));
    set_index_read_hook(counting_hook(Rc::clone(&count)));
    let off = f
        .store
        .dai_resolve(
            CUSTOMER,
            &[at(Some(&site), "10.0.0.9", NOON)],
            DaiResolveOptions::default(),
            NOW,
        )
        .unwrap();
    assert!(off[0].is_ok());
    assert_eq!(count.get(), 0);
}

#[test]
fn account_combination_sorts_by_latest_evidence_and_cuts_to_sixteen() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let ids: Vec<_> = (1..=20).map(|n| account(&f, n)).collect();
    for (n, id) in ids.iter().enumerate() {
        radius(
            &f,
            &site,
            addr,
            Some(device),
            NOON - HOUR,
            NOON + i64::try_from(n).unwrap() * NS,
            *id,
        );
    }
    // A newer index entry moves the oldest RADIUS account to the front.
    evidence(
        &f,
        &site,
        addr,
        NOON + MINUTE,
        ids[0],
        AccountEvidenceSource::Kerberos,
    );
    let rows = resolve(&f, &[at(Some(&site), "10.0.0.9", NOON + HOUR)])
        .remove(0)
        .accounts
        .unwrap();
    // RADIUS entries ended before the item; only the index account remains.
    assert_eq!(rows.len(), 1);
    let rows = resolve(
        &f,
        &[window(Some(&site), "10.0.0.9", NOON - HOUR, NOON + HOUR)],
    )
    .remove(0)
    .accounts
    .unwrap();
    assert_eq!(rows.len(), 16);
    let expected: Vec<_> = std::iter::once(ids[0])
        .chain(ids[5..].iter().rev().copied())
        .collect();
    assert_eq!(rows.iter().map(|r| r.account).collect::<Vec<_>>(), expected);
    assert_eq!(
        rows[0].evidence_sources,
        vec![Source::RadiusSession, Source::Kerberos]
    );
}

#[test]
fn past_ips_uses_open_binding_effective_end() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let mut row = f.binding("10.0.0.9", NOON);
    row.end = None;
    row.last_strong = NOON - HOUR;
    row.inactivity = 30 * MINUTE;
    let addr = ip("10.0.0.8");
    let start = NOON - 2 * HOUR;
    f.put(
        super::super::super::super::DAI_BINDINGS,
        &binding_key(CUSTOMER, &site, addr, start),
        &row,
    );
    f.put(
        super::super::super::super::DAI_DEVICE_BINDINGS,
        &device_binding_key(CUSTOMER, device, &site, addr, start),
        &(),
    );
    let result = resolve(&f, &[at(Some(&site), "10.0.0.9", NOON)]).remove(0);
    assert_eq!(
        result.past_ips.unwrap(),
        vec![crate::DaiPastIp {
            site,
            ip: addr,
            start,
            end: NOON - 30 * MINUTE
        }]
    );
}

#[test]
fn disabled_enrichments_do_not_read_their_tables() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.9");
    f.applied(A, &long_ack(NOON, "10.0.0.9", 9));
    let device = f.owner(9);
    let item = at(Some(&site), "10.0.0.9", NOON);
    let account_key = binding_key(CUSTOMER, &site, addr, NOON);
    let history_key = binding_key(CUSTOMER, &site, ip("10.0.0.8"), NOON - HOUR);
    let db = f.db();
    let accounts = db
        .cf_handle(super::super::super::super::DAI_ACCOUNT_BINDINGS)
        .unwrap();
    let bindings = db
        .cf_handle(super::super::super::super::DAI_BINDINGS)
        .unwrap();
    // Invalid values make an accidental optional read observable.
    db.put_cf(accounts, &account_key, []).unwrap();
    db.put_cf(bindings, &history_key, []).unwrap();
    f.put(
        super::super::super::super::DAI_DEVICE_BINDINGS,
        &device_binding_key(CUSTOMER, device, &site, ip("10.0.0.8"), NOON - HOUR),
        &(),
    );
    let call = |options| {
        f.store
            .dai_resolve(CUSTOMER, std::slice::from_ref(&item), options, NOW)
    };
    let result = call(DaiResolveOptions::default())
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(result.accounts, None);
    assert_eq!(result.past_ips, None);
    assert!(
        call(DaiResolveOptions {
            with_accounts: true,
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        call(DaiResolveOptions {
            with_past_ips: true,
            ..Default::default()
        })
        .is_err()
    );
    db.delete_cf(accounts, &account_key).unwrap();
    let result = call(DaiResolveOptions {
        with_accounts: true,
        ..Default::default()
    })
    .unwrap()
    .remove(0)
    .unwrap();
    assert_eq!(result.accounts, Some(vec![]));
    assert_eq!(result.past_ips, None);
    db.delete_cf(bindings, &history_key).unwrap();
    db.put_cf(accounts, &account_key, []).unwrap();
    let result = call(DaiResolveOptions {
        with_past_ips: true,
        ..Default::default()
    })
    .unwrap()
    .remove(0)
    .unwrap();
    assert_eq!(result.accounts, None);
    assert_eq!(result.past_ips, Some(vec![]));
}

#[test]
fn ip_gap_keeps_accounts_and_open_radius_expires_exclusively() {
    let f = setup();
    let site = f.store.ensure_default_site(CUSTOMER).unwrap();
    let addr = ip("10.0.0.8");
    let radius_id = account(&f, 1);
    let index_id = account(&f, 2);
    radius(&f, &site, addr, None, NOON, NOW, radius_id);
    let key = binding_key(CUSTOMER, &site, addr, NOON);
    let mut row: RadiusAccountRow = super::super::super::super::deserialize(
        &f.db()
            .get_cf(
                f.db()
                    .cf_handle(super::super::super::super::DAI_ACCOUNT_BINDINGS)
                    .unwrap(),
                &key,
            )
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    row.end = None;
    row.last = NOON;
    row.inactivity = HOUR;
    f.put(super::super::super::super::DAI_ACCOUNT_BINDINGS, &key, &row);
    radius(
        &f,
        &site,
        addr,
        None,
        NOON - HOUR,
        NOW,
        Uuid::from_u128(999),
    );
    evidence(&f, &site, addr, NOON, index_id, AccountEvidenceSource::Ntlm);
    let item = at(Some(&site), "10.0.0.8", NOON);
    let result = resolve(&f, std::slice::from_ref(&item)).remove(0);
    assert_eq!(result.kind, DaiSubjectKind::Ip);
    assert_eq!(
        result
            .accounts
            .as_ref()
            .unwrap()
            .iter()
            .map(|r| r.account)
            .collect::<Vec<_>>(),
        vec![radius_id, index_id]
    );
    collecting(&f, A, NOW);
    set_resolver_point(&f, A, Some(NOON - NS));
    let gap = resolve(&f, &[item]).remove(0);
    assert_eq!(gap.kind, DaiSubjectKind::EvidenceGap);
    assert_eq!(gap.accounts, result.accounts);
    assert_eq!(gap.past_ips, Some(vec![]));
    let expired = resolve(&f, &[at(Some(&site), "10.0.0.8", NOON + HOUR)]).remove(0);
    assert_eq!(
        expired
            .accounts
            .unwrap()
            .iter()
            .map(|r| r.account)
            .collect::<Vec<_>>(),
        vec![index_id]
    );
}
