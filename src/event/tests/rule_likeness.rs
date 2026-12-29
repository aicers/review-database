//! The rule likeness of the four details that have one.

use std::collections::HashMap;

use review_protocol::types::{
    DetectionModel, NotComparedReason, RawEventKind, RuleLikeness, RuleMember,
};

use super::{
    super::{
        fixture::{
            compared, compared_without_candidates, rule_likeness_events, rule_likeness_mut, stored,
        },
        record::encode_event,
    },
    *,
};
use crate::{
    AttrCmpKind, EventCategory, PacketAttr, Response, ResponseKind, ScoreCondition,
    TriagePolicyInput, ValueKind,
};

/// Every form of the field: none, each reason a comparison was not made, a full
/// result and one with no candidate.
fn likenesses() -> Vec<Option<RuleLikeness>> {
    [
        NotComparedReason::Disabled,
        NotComparedReason::TooFewRules,
        NotComparedReason::TooFewSamples,
        NotComparedReason::OutOfTime,
        NotComparedReason::NotCarried,
    ]
    .into_iter()
    .map(|reason| Some(RuleLikeness::NotCompared { reason }))
    .chain([None, Some(compared()), Some(compared_without_candidates())])
    .collect()
}

fn members_mut(event: &mut DetectionEvent) -> impl Iterator<Item = &mut RuleMember> {
    let Some(RuleLikeness::Compared { candidates, .. }) = rule_likeness_mut(event) else {
        panic!("a full rule likeness");
    };
    candidates.iter_mut().flat_map(|c| &mut c.members)
}

#[test]
fn rule_likeness_survives_a_reopen_and_a_restore() {
    let mut events: Vec<_> = likenesses()
        .iter()
        .flat_map(|likeness| rule_likeness_events(likeness.as_ref()))
        .collect();
    // Each a nanosecond after the one before, the order they are read in.
    for (event, nanos) in events.iter_mut().zip(1..) {
        event.time = at(nanos);
        if let Target::RawEvent { time, .. } = &mut event.target {
            *time = event.time;
        }
    }
    for event in &events {
        assert_eq!(event.validate(), Ok(()));
    }
    // One of each model has rules with an author and with none.
    let with_authors = events.iter().cloned().filter_map(|mut event| {
        matches!(
            rule_likeness_mut(&mut event),
            Some(RuleLikeness::Compared { candidates, .. }) if !candidates.is_empty()
        )
        .then(|| {
            members_mut(&mut event)
                .map(|member| member.author.is_some())
                .collect::<Vec<_>>()
        })
    });
    assert_eq!(
        with_authors.collect::<Vec<_>>(),
        vec![vec![true, false, false]; 4]
    );
    assert_survive_a_reopen_and_a_restore(&events);
}

#[test]
fn rule_likeness_negative_zeros_are_stored_as_positive_ones() {
    let (_permit, store) = setup_store();
    let db = store.events();
    for event in rule_likeness_events(Some(&compared())) {
        for index in 0..members_mut(&mut event.clone()).count() {
            for evidence in [false, true] {
                let with = |zero: f64| {
                    let mut event = event.clone();
                    let member = members_mut(&mut event).nth(index).unwrap();
                    if evidence {
                        member.evidence = zero;
                    } else {
                        member.similarity = zero;
                    }
                    event
                };
                let (negative, positive) = (with(-0.0), with(0.0));
                let bytes = encode_event(&positive).unwrap();
                assert_ne!(bytes, encode_event(&event).unwrap());
                assert_eq!(encode_event(&negative).unwrap(), bytes);

                let key = db.put(&negative, &stamp()).unwrap();
                assert_eq!(
                    db.put_unless_stored(&positive, &stamp()).unwrap(),
                    PutOutcome::AlreadyStored
                );
                let (_, record) = records(&db).into_iter().find(|(k, _)| *k == key).unwrap();
                let (mut read, _) = record.into_parts();
                assert_eq!(read, negative);
                let member = members_mut(&mut read).nth(index).unwrap();
                let zero = if evidence {
                    member.evidence
                } else {
                    member.similarity
                };
                assert!(zero.is_sign_positive());
            }
        }
    }
}

/// What the filters, the counts and the triage policies make of `event`.
fn outcomes(event: &DetectionEvent) -> Vec<String> {
    let record = stored(event.clone());
    let policy = TriagePolicyInput {
        id: 1,
        name: "policy".to_owned(),
        creation_time: time(),
        packet_attr: vec![PacketAttr {
            raw_event_kind: RawEventKind::Http,
            attr_name: "URI".to_owned(),
            value_kind: ValueKind::String,
            cmp_kind: AttrCmpKind::NotContain,
            first_value: bincode::serialize("not in it").unwrap(),
            second_value: None,
            weight: Some(0.5),
        }],
        score: vec![ScoreCondition {
            threat_category: event.category.map(EventCategory::from),
            detection_model: event.detection_model,
            score: 0.5,
            weight: Some(2.0),
        }],
        response: vec![Response {
            minimum_score: 0.0,
            kind: ResponseKind::Manual,
        }],
    };
    let with = |change: &dyn Fn(&mut EventFilter)| {
        let mut filter = EventFilter::new(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, None, None, None,
        );
        change(&mut filter);
        filter
    };
    let filters = [
        with(&|_| ()),
        with(&|f| f.detection_models = Some(vec![event.detection_model])),
        with(&|f| f.detection_models = Some(vec![DetectionModel::PortScan])),
        with(&|f| f.raw_event_kinds = Some(vec![RawEventKind::Http])),
        with(&|f| f.categories = Some(vec![None])),
        with(&|f| f.originator = Some(ip("10.0.0.1"))),
        with(&|f| f.score_min = Some(1.0)),
        with(&|f| f.score_max = Some(1.0)),
        with(&|f| f.triage_policies = Some(vec![policy.clone()])),
    ];
    let mut outcomes = vec![format!(
        "{:?} {:?}",
        event.score,
        record.score_against_policies(std::slice::from_ref(&policy))
    )];
    for filter in &filters {
        let mut models = HashMap::new();
        record.count_detection_model(&mut models, filter).unwrap();
        let mut categories = HashMap::new();
        record.count_category(&mut categories, filter).unwrap();
        let mut countries = HashMap::new();
        record.count_country(&mut countries, filter).unwrap();
        let mut addresses = HashMap::new();
        record.count_ip_address(&mut addresses, filter).unwrap();
        let mut addresses: Vec<_> = addresses.into_iter().collect();
        addresses.sort_unstable();
        outcomes.push(format!(
            "{:?} {models:?} {categories:?} {countries:?} {addresses:?}",
            record.matches(filter).unwrap()
        ));
    }
    outcomes
}

#[test]
fn rule_likeness_changes_no_filter_count_score_or_triage_outcome() {
    let plain = rule_likeness_events(None).map(|event| outcomes(&event));
    for outcomes in &plain {
        // The policy scores each of them, so its outcome could change.
        assert!(outcomes[0].contains("TriageScore"), "{outcomes:?}");
    }
    for likeness in likenesses() {
        let events = rule_likeness_events(likeness.as_ref());
        assert_eq!(events.map(|event| outcomes(&event)), plain);
    }
}
