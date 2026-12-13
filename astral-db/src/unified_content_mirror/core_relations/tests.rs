use super::*;
use crate::unified_content_mirror::{CandidateContentRow, ContentMirrorLimits};
use std::time::Duration;

fn put(
    families: &mut [(ContentFamily, Vec<CandidateContentRow>)],
    family: ContentFamily,
    key: Vec<u8>,
    value: Vec<u8>,
) {
    families
        .iter_mut()
        .find(|(item, _)| *item == family)
        .unwrap()
        .1
        .push(CandidateContentRow { key, value });
}
fn id(value: u8) -> Vec<u8> {
    vec![value; 16]
}
fn data() -> Vec<(ContentFamily, Vec<CandidateContentRow>)> {
    use ContentFamily as F;
    let mut families: Vec<_> = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| (family, vec![]))
        .collect();
    put(&mut families, F::Users, id(1), vec![1, F::Users as u8, 1]);
    let mut identity = vec![1, F::IdentityCards as u8];
    identity.extend(id(1));
    identity.extend(1u64.to_be_bytes());
    identity.extend([1, 0, 0]);
    put(&mut families, F::IdentityCards, id(2), identity);
    put(
        &mut families,
        F::Tenants,
        id(3),
        vec![1, F::Tenants as u8, 0, 1],
    );
    let mut card = vec![1, F::UserCards as u8];
    card.extend(id(1));
    card.extend(id(3));
    card.push(1);
    card.extend(1u64.to_be_bytes());
    card.extend([0, 0]);
    put(&mut families, F::UserCards, id(4), card);
    let mut rule = vec![1, F::RuleSets as u8];
    rule.extend(id(3));
    rule.extend(2u32.to_be_bytes());
    rule.extend(b"v1");
    rule.push(1);
    rule.extend(1u64.to_be_bytes());
    put(&mut families, F::RuleSets, id(5), rule);
    let mut version = id(5);
    version.extend(2u32.to_be_bytes());
    version.extend(b"v1");
    put(
        &mut families,
        F::RuleSetVersions,
        version,
        vec![1, F::RuleSetVersions as u8],
    );
    let mut binding = vec![1, F::Bindings as u8];
    binding.extend(id(4));
    binding.extend(id(5));
    binding.extend([1, 0, 0, 1, 1, 0]);
    put(&mut families, F::Bindings, id(6), binding);
    families
}
fn image(families: Vec<(ContentFamily, Vec<CandidateContentRow>)>) -> CandidateContentImage {
    CandidateContentImage::prepare(
        families,
        ContentMirrorLimits::new(100, 10_000, Duration::from_secs(30)).unwrap(),
    )
    .unwrap()
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn valid_candidate_has_closed_core_references() {
    assert_eq!(
        validate_core_content_relations(&image(data()), deadline()),
        Ok(())
    );
}
#[test]
fn missing_principal_or_current_version_is_not_a_complete_candidate() {
    let mut missing = data();
    missing
        .iter_mut()
        .find(|(family, _)| *family == ContentFamily::Users)
        .unwrap()
        .1
        .clear();
    assert_eq!(
        validate_core_content_relations(&image(missing), deadline()),
        Err(Error::Inconsistent)
    );
    let mut missing = data();
    missing
        .iter_mut()
        .find(|(family, _)| *family == ContentFamily::RuleSetVersions)
        .unwrap()
        .1
        .clear();
    assert_eq!(
        validate_core_content_relations(&image(missing), deadline()),
        Err(Error::Inconsistent)
    );
}
#[test]
fn tenant_cycles_and_duplicate_active_bindings_are_rejected() {
    let mut cyclic = data();
    let tenant = &mut cyclic
        .iter_mut()
        .find(|(family, _)| *family == ContentFamily::Tenants)
        .unwrap()
        .1[0]
        .value;
    *tenant = vec![1, ContentFamily::Tenants as u8, 1];
    tenant.extend(id(7));
    tenant.push(1);
    let mut child = vec![1, ContentFamily::Tenants as u8, 1];
    child.extend(id(3));
    child.push(1);
    put(&mut cyclic, ContentFamily::Tenants, id(7), child);
    assert_eq!(
        validate_core_content_relations(&image(cyclic), deadline()),
        Err(Error::Inconsistent)
    );
    let mut duplicated = data();
    let value = duplicated
        .iter()
        .find(|(family, _)| *family == ContentFamily::Bindings)
        .unwrap()
        .1[0]
        .value
        .clone();
    put(&mut duplicated, ContentFamily::Bindings, id(8), value);
    assert_eq!(
        validate_core_content_relations(&image(duplicated), deadline()),
        Err(Error::Inconsistent)
    );
}
#[test]
fn expired_validation_budget_fails_closed() {
    assert_eq!(
        validate_core_content_relations(&image(data()), Instant::now()),
        Err(Error::Timeout)
    );
}

fn framed(out: &mut Vec<u8>, field: &[u8]) {
    out.extend((field.len() as u32).to_be_bytes());
    out.extend(field);
}

#[test]
fn confirmation_must_reference_exact_binding_and_version() {
    use ContentFamily as F;
    let mut candidate = data();
    let mut confirmation = vec![1, F::BindingConfirmations as u8];
    confirmation.extend(id(6));
    confirmation.extend(id(5));
    confirmation.extend(id(1));
    for field in [
        b"v1".as_slice(),
        b"scope".as_slice(),
        b"operation".as_slice(),
        b"100".as_slice(),
    ] {
        framed(&mut confirmation, field);
    }
    confirmation.push(0);
    put(
        &mut candidate,
        F::BindingConfirmations,
        id(7),
        confirmation.clone(),
    );
    assert_eq!(
        validate_core_content_relations(&image(candidate), deadline()),
        Ok(())
    );
    let mut wrong = data();
    let mut modified = confirmation.clone();
    modified[18..34].copy_from_slice(&id(9));
    put(&mut wrong, F::BindingConfirmations, id(7), modified);
    assert_eq!(
        validate_core_content_relations(&image(wrong), deadline()),
        Err(Error::Inconsistent)
    );
    let mut duplicate = data();
    put(
        &mut duplicate,
        F::BindingConfirmations,
        id(7),
        confirmation.clone(),
    );
    put(&mut duplicate, F::BindingConfirmations, id(8), confirmation);
    assert_eq!(
        validate_core_content_relations(&image(duplicate), deadline()),
        Err(Error::Inconsistent)
    );
}

fn session_data() -> Vec<(ContentFamily, Vec<CandidateContentRow>)> {
    use ContentFamily as F;
    let mut candidate = data();
    let mut credential = vec![1, F::CredentialStates as u8];
    credential.extend(id(1));
    credential.push(1);
    credential.extend(1u64.to_be_bytes());
    credential.push(0);
    put(&mut candidate, F::CredentialStates, id(7), credential);
    let mut family = vec![1, F::SessionFamilies as u8];
    family.extend(id(1));
    family.extend(1u64.to_be_bytes());
    family.push(1);
    family.extend(1000i64.to_be_bytes());
    put(&mut candidate, F::SessionFamilies, id(8), family);
    let mut session = vec![1, F::Sessions as u8];
    for value in [1, 2, 4, 3, 8, 7] {
        session.extend(id(value));
    }
    for _ in 0..3 {
        session.extend(1u64.to_be_bytes());
    }
    session.push(1);
    session.extend(1000i64.to_be_bytes());
    put(&mut candidate, F::Sessions, id(9), session);
    let mut token = vec![1, F::RefreshTokenStates as u8];
    token.extend(id(9));
    token.extend(id(8));
    token.extend([42; 32]);
    token.extend(1u64.to_be_bytes());
    token.push(1);
    token.extend(1000i64.to_be_bytes());
    put(&mut candidate, F::RefreshTokenStates, id(10), token);
    candidate
}

#[test]
fn session_references_must_share_owner_and_refresh_family() {
    use ContentFamily as F;
    assert_eq!(
        validate_core_content_relations(&image(session_data()), deadline()),
        Ok(())
    );
    let mut wrong = session_data();
    let value = &mut wrong
        .iter_mut()
        .find(|(family, _)| *family == F::Sessions)
        .unwrap()
        .1[0]
        .value;
    value[18..34].copy_from_slice(&id(3));
    assert_eq!(
        validate_core_content_relations(&image(wrong), deadline()),
        Err(Error::Inconsistent)
    );
    let mut duplicate = session_data();
    let token = duplicate
        .iter()
        .find(|(family, _)| *family == F::RefreshTokenStates)
        .unwrap()
        .1[0]
        .value
        .clone();
    put(&mut duplicate, F::RefreshTokenStates, id(11), token);
    assert_eq!(
        validate_core_content_relations(&image(duplicate), deadline()),
        Err(Error::Inconsistent)
    );
}

type PublicationFixture = (
    Vec<(ContentFamily, Vec<CandidateContentRow>)>,
    Vec<u8>,
    [u8; 32],
);

fn publication_data() -> PublicationFixture {
    use astral_types::unified_authorization::{
        AuthorizationId, PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
    };
    use ContentFamily as F;
    let mut candidate = data();
    let mut key = id(3);
    key.push(1);
    key.extend(id(4));
    let artifact = [60; 32];
    let approval = [61; 32];
    let reference = b"reference";
    let anchor = PublicationBootstrapAnchor::prepare(
        PublicationScope {
            tenant_id: AuthorizationId::from_bytes([3; 16]),
            aggregate_id: AuthorizationId::from_bytes([4; 16]),
            kind: PublicationScopeKind::CardBindings,
        },
        AuthorizationId::from_bytes([20; 16]),
        artifact,
        approval,
        reference.to_vec(),
        100,
    )
    .unwrap();
    let commitment = anchor.boundary().commitment_hash;
    let mut anchor_bytes = vec![1, F::PublicationAnchors as u8];
    anchor_bytes.extend(&key);
    anchor_bytes.extend(1u64.to_be_bytes());
    anchor_bytes.extend(artifact);
    anchor_bytes.extend(approval);
    framed(&mut anchor_bytes, reference);
    anchor_bytes.extend(100i64.to_be_bytes());
    put(&mut candidate, F::PublicationAnchors, id(20), anchor_bytes);
    let mut record_key = key.clone();
    record_key.extend(1u64.to_be_bytes());
    let mut record = vec![1, F::PublicationRecords as u8];
    record.extend(0u64.to_be_bytes());
    record.extend(1u64.to_be_bytes());
    record.extend(0u16.to_be_bytes());
    record.extend([0; 32]);
    record.extend(artifact);
    record.extend([0; 32]);
    record.extend(commitment);
    record.push(1);
    record.extend(id(20));
    record.extend([0, 0]);
    record.extend(100i64.to_be_bytes());
    put(&mut candidate, F::PublicationRecords, record_key, record);
    let mut head = vec![1, F::PublicationHeads as u8];
    head.extend(1u64.to_be_bytes());
    head.extend(1u64.to_be_bytes());
    head.extend(artifact);
    head.extend(commitment);
    put(&mut candidate, F::PublicationHeads, key.clone(), head);
    (candidate, key, commitment)
}

#[test]
fn publication_genesis_requires_matching_anchor_and_head() {
    use ContentFamily as F;
    let (candidate, _, _) = publication_data();
    assert_eq!(
        validate_core_content_relations(&image(candidate), deadline()),
        Ok(())
    );
    let (mut bad, _, _) = publication_data();
    let head = &mut bad
        .iter_mut()
        .find(|(family, _)| *family == F::PublicationHeads)
        .unwrap()
        .1[0]
        .value;
    *head.last_mut().unwrap() ^= 1;
    assert_eq!(
        validate_core_content_relations(&image(bad), deadline()),
        Err(Error::Inconsistent)
    );
    let (mut bad, _, _) = publication_data();
    bad.iter_mut()
        .find(|(family, _)| *family == F::PublicationAnchors)
        .unwrap()
        .1
        .clear();
    assert_eq!(
        validate_core_content_relations(&image(bad), deadline()),
        Err(Error::Inconsistent)
    );
}

#[test]
fn publication_events_are_contiguous_and_no_orphans_are_accepted() {
    use ContentFamily as F;
    let (mut candidate, scope, prior) = publication_data();
    let artifact = [62; 32];
    let commitment = [72; 32];
    let mut record_key = scope.clone();
    record_key.extend(2u64.to_be_bytes());
    let mut record = vec![1, F::PublicationRecords as u8];
    record.extend(1u64.to_be_bytes());
    record.extend(2u64.to_be_bytes());
    record.extend(1u16.to_be_bytes());
    record.extend(prior);
    record.extend(artifact);
    record.extend([71; 32]);
    record.extend(commitment);
    record.push(0);
    record.push(1);
    record.extend(id(21));
    record.push(1);
    record.extend(id(22));
    record.extend(101i64.to_be_bytes());
    put(
        &mut candidate,
        F::PublicationRecords,
        record_key.clone(),
        record,
    );
    let mut event_key = record_key;
    event_key.extend(0u16.to_be_bytes());
    let mut event = vec![1, F::PublicationEvents as u8];
    event.extend(id(21));
    event.extend(id(22));
    event.extend(1u64.to_be_bytes());
    event.extend(2u64.to_be_bytes());
    event.extend([70; 32]);
    put(&mut candidate, F::PublicationEvents, event_key, event);
    let head = &mut candidate
        .iter_mut()
        .find(|(family, _)| *family == F::PublicationHeads)
        .unwrap()
        .1[0]
        .value;
    *head = vec![1, F::PublicationHeads as u8];
    head.extend(2u64.to_be_bytes());
    head.extend(2u64.to_be_bytes());
    head.extend(artifact);
    head.extend(commitment);
    assert_eq!(
        validate_core_content_relations(&image(candidate), deadline()),
        Ok(())
    );
    let (mut missing, _, _) = publication_data();
    let mut orphan_key = scope;
    orphan_key.extend(1u64.to_be_bytes());
    orphan_key.extend(0u16.to_be_bytes());
    put(
        &mut missing,
        F::PublicationEvents,
        orphan_key,
        vec![1, F::PublicationEvents as u8],
    );
    assert_eq!(
        validate_core_content_relations(&image(missing), deadline()),
        Err(Error::Inconsistent)
    );
}

#[test]
fn incremental_publication_validation_checks_only_the_signed_suffix() {
    use astral_types::unified_authorization::{
        AuthorizationId, PublicationScope, PublicationScopeKind,
    };
    use ContentFamily as F;
    let (mut merged_rows, scope_key, prior_commitment) = publication_data();
    let (old_rows, _, _) = publication_data();
    let old = image(old_rows);
    let scope = PublicationScope {
        tenant_id: AuthorizationId::from_bytes([3; 16]),
        aggregate_id: AuthorizationId::from_bytes([4; 16]),
        kind: PublicationScopeKind::CardBindings,
    };
    let artifact = [62; 32];
    let commitment = [72; 32];
    let mut record_key = scope_key.clone();
    record_key.extend(2u64.to_be_bytes());
    let mut record = vec![1, F::PublicationRecords as u8];
    record.extend(1u64.to_be_bytes());
    record.extend(2u64.to_be_bytes());
    record.extend(1u16.to_be_bytes());
    record.extend(prior_commitment);
    record.extend(artifact);
    record.extend([71; 32]);
    record.extend(commitment);
    record.extend([0, 1]);
    record.extend(id(21));
    record.push(1);
    record.extend(id(22));
    record.extend(101i64.to_be_bytes());
    let mut event_key = record_key.clone();
    event_key.extend(0u16.to_be_bytes());
    let mut event = vec![1, F::PublicationEvents as u8];
    event.extend(id(21));
    event.extend(id(22));
    event.extend(1u64.to_be_bytes());
    event.extend(2u64.to_be_bytes());
    event.extend([70; 32]);
    let mut head = vec![1, F::PublicationHeads as u8];
    head.extend(2u64.to_be_bytes());
    head.extend(2u64.to_be_bytes());
    head.extend(artifact);
    head.extend(commitment);

    let mut changes_rows: Vec<_> = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| (family, vec![]))
        .collect();
    put(
        &mut changes_rows,
        F::PublicationHeads,
        scope_key.clone(),
        head.clone(),
    );
    put(
        &mut changes_rows,
        F::PublicationRecords,
        record_key.clone(),
        record.clone(),
    );
    put(
        &mut changes_rows,
        F::PublicationEvents,
        event_key.clone(),
        event.clone(),
    );
    let changes = image(changes_rows);

    put(
        &mut merged_rows,
        F::PublicationRecords,
        record_key.clone(),
        record,
    );
    put(
        &mut merged_rows,
        F::PublicationEvents,
        event_key.clone(),
        event.clone(),
    );
    let prior_head = merged_rows
        .iter_mut()
        .find(|(family, _)| *family == F::PublicationHeads)
        .unwrap()
        .1
        .first_mut()
        .unwrap();
    prior_head.value = head;
    let merged = image(merged_rows);
    assert_eq!(
        publication::validate_incremental(&old, &changes, &merged, &[scope], deadline()),
        Ok(())
    );

    let mut bad_rows: Vec<_> = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| (family, vec![]))
        .collect();
    let mut bad_event_key = scope_key;
    bad_event_key.extend(2u64.to_be_bytes());
    bad_event_key.extend(0u16.to_be_bytes());
    let mut bad_event = event;
    bad_event[34] ^= 1;
    put(
        &mut bad_rows,
        F::PublicationHeads,
        {
            let mut key = id(3);
            key.push(1);
            key.extend(id(4));
            key
        },
        {
            let mut value = vec![1, F::PublicationHeads as u8];
            value.extend(2u64.to_be_bytes());
            value.extend(2u64.to_be_bytes());
            value.extend(artifact);
            value.extend(commitment);
            value
        },
    );
    let mut bad_record_key = id(3);
    bad_record_key.push(1);
    bad_record_key.extend(id(4));
    bad_record_key.extend(2u64.to_be_bytes());
    put(&mut bad_rows, F::PublicationRecords, bad_record_key, {
        let mut value = vec![1, F::PublicationRecords as u8];
        value.extend(1u64.to_be_bytes());
        value.extend(2u64.to_be_bytes());
        value.extend(1u16.to_be_bytes());
        value.extend(prior_commitment);
        value.extend(artifact);
        value.extend([71; 32]);
        value.extend(commitment);
        value.extend([0, 1]);
        value.extend(id(21));
        value.push(1);
        value.extend(id(22));
        value.extend(101i64.to_be_bytes());
        value
    });
    put(
        &mut bad_rows,
        F::PublicationEvents,
        bad_event_key,
        bad_event,
    );
    let bad = image(bad_rows);
    assert_eq!(
        publication::validate_incremental(&old, &bad, &merged, &[scope], deadline()),
        Err(Error::Inconsistent)
    );
}
