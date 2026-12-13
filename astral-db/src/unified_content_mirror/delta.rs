//! Governance updates own entire card or rule-set groups. Existing rows
//! cannot disappear: unbinding and revocation are durable tombstones.
//! A missing row, changed immutable prefix or stale root requires recovery.
use super::SessionCacheMissCapture;
use super::{
    binding_capture,
    capture_util::CaptureBudget,
    core_relations,
    full_capture::{AggregateBudget, PublicationChecks},
    identity_capture, policy_index, publication_capture, publication_proof, revisions,
    rule_capture, CandidateContentImage as Image, ContentFamily as F, ContentMirror,
    ContentMirrorError as Error, ContentMirrorLimits, ContentObservation, ContentPublicationBudget,
    FullContentCaptureError as CaptureError, FAMILIES,
};
use crate::{
    unified_governance_admission::UnifiedGovernanceAdmissionVerifier, UnifiedDatabaseAuthority,
};
use astral_types::unified_authorization::{
    PublicationBootstrapAnchor, PublicationScope, PublicationScopeKind,
};
use sqlx::{MySql, Transaction};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(super) struct CheckedBase {
    pub(super) writer: [u8; 32],
    pub(super) key: [u8; 32],
    pub(super) sdk: usize,
}

pub struct GovernanceDeltaRequest<'a> {
    pub authority: &'a UnifiedDatabaseAuthority,
    pub verifier: &'a UnifiedGovernanceAdmissionVerifier,
    pub scopes: &'a [PublicationScope],
    pub anchors: &'a [PublicationBootstrapAnchor],
    pub limits: ContentMirrorLimits,
    pub budget: ContentPublicationBudget,
    pub deadline: Instant,
}

/// Private successor bound to the precise root used for the merge.
pub struct GovernanceDelta {
    expected: ContentObservation,
    image: Image,
    revisions: revisions::Revisions,
    deadline: Instant,
    expires: Instant,
    sdk: usize,
}

impl GovernanceDelta {
    pub fn checked_scopes(&self) -> usize {
        self.image.rows[&F::PublicationHeads].len()
    }
    pub fn checked_sdk_mappings(&self) -> usize {
        self.sdk
    }

    pub fn install(self, mirror: &ContentMirror) -> Result<ContentObservation, Error> {
        let generation = self
            .expected
            .generation()
            .checked_add(1)
            .ok_or(Error::Capacity)?;
        mirror.install(
            &self.expected,
            self.image,
            self.revisions,
            generation,
            self.expires,
            self.deadline,
        )
    }
}

async fn collect(
    tx: &mut Transaction<'_, MySql>,
    req: &GovernanceDeltaRequest<'_>,
    old: &Image,
) -> Result<Image, CaptureError> {
    let mut budget = AggregateBudget::new(req.limits);
    let mut rows: BTreeMap<_, Vec<_>> = FAMILIES
        .into_iter()
        .map(|family| (family, Vec::new()))
        .collect();
    let mut keys = BTreeSet::new();
    for &scope in req.scopes {
        if !keys.insert(publication_proof::scope_key(scope)) || Instant::now() >= req.deadline {
            return Err(CaptureError::Invalid);
        }
        macro_rules! capture {
            ($module:ident) => {{
                let group = $module::capture(tx, req.authority, budget.remaining()?, Some(scope))
                    .await
                    .map_err(|_| {
                        tracing::warn!(
                            stage = stringify!($module),
                            "governance delta capture failed"
                        );
                        CaptureError::Unknown
                    })?;
                budget.record(group.row_count(), group.byte_count())?;
                for (family, values) in group.into_families() {
                    rows.entry(family).or_default().extend(values);
                }
            }};
        }
        match scope.kind {
            PublicationScopeKind::CardBindings => {
                let mut card_budget = CaptureBudget::new(budget.remaining()?);
                let cards = identity_capture::cards(
                    tx,
                    &mut card_budget,
                    Some(scope.aggregate_id.as_bytes()),
                )
                .await
                .map_err(|_| {
                    tracing::warn!(stage = "identity_cards", "governance delta capture failed");
                    CaptureError::Unknown
                })?;
                budget.record(card_budget.rows, card_budget.bytes)?;
                rows.entry(F::UserCards).or_default().extend(cards);
            }
            PublicationScopeKind::SharedRuleSet => capture!(rule_capture),
        }
        capture!(binding_capture);
        let (prior, _) = core_relations::read_publication_head(old, scope).map_err(|_| {
            tracing::error!(
                stage = "base_publication_head",
                "governance delta capture failed"
            );
            CaptureError::Unknown
        })?;
        let group = publication_capture::capture(
            tx,
            req.authority,
            budget.remaining()?,
            Some(scope),
            Some(prior.publication_revision.get()),
        )
        .await
        .map_err(|_| {
            tracing::warn!(
                stage = "publication_suffix",
                "governance delta capture failed"
            );
            CaptureError::Unknown
        })?;
        budget.record(group.row_count(), group.byte_count())?;
        for (family, values) in group.into_families() {
            rows.entry(family).or_default().extend(values);
        }
    }
    let changes = Image::prepare_until(rows, req.limits, Some(req.deadline)).map_err(|_| {
        tracing::warn!(stage = "image_prepare", "governance delta capture failed");
        CaptureError::Unknown
    })?;
    if !changes.rows[&F::PublicationHeads].keys().eq(keys.iter()) {
        tracing::warn!(stage = "scope_inventory", "governance delta capture failed");
        return Err(CaptureError::Unknown);
    }
    Ok(changes)
}

// Only the current head and mutable source rows can be updated. Compare the
// immutable history by prefix, including the exact prior commit at a gap.
fn check_prior(
    old: &Image,
    changes: &Image,
    scope: PublicationScope,
    deadline: Instant,
) -> Result<(), Error> {
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    let (before, _) = core_relations::read_publication_head(old, scope)?;
    let (after, _) = core_relations::read_publication_head(changes, scope)?;
    if after.publication_revision < before.publication_revision
        || after.source_generation < before.source_generation
        || (after.publication_revision == before.publication_revision && before != after)
    {
        return Err(Error::Changed);
    }
    let index = old.policy_index.as_ref().ok_or(Error::Changed)?;
    let id = scope.aggregate_id.as_bytes();
    let require = |family, key: &[u8]| {
        if changes.get(family, key).is_none() {
            return Err(Error::Changed);
        }
        Ok(())
    };
    match scope.kind {
        PublicationScopeKind::CardBindings => {
            for binding in policy_index::binding_ids(index, id).ok_or(Error::Capacity)? {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                require(F::Bindings, binding)?;
                for confirmation in
                    policy_index::binding_confirmation_ids(index, binding).ok_or(Error::Capacity)?
                {
                    if Instant::now() >= deadline {
                        return Err(Error::Timeout);
                    }
                    require(F::BindingConfirmations, confirmation)?;
                }
            }
        }
        PublicationScopeKind::SharedRuleSet => {
            for confirmation in
                policy_index::rule_confirmation_ids(index, id).ok_or(Error::Capacity)?
            {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                require(F::RuleSetConfirmations, confirmation)?;
            }
        }
    }
    Ok(())
}

fn merge(
    image: &mut Image,
    revisions: &mut revisions::Revisions,
    changes: &Image,
    limits: ContentMirrorLimits,
    deadline: Instant,
) -> Result<(), Error> {
    let index = image.policy_index.as_mut().ok_or(Error::Changed)?;
    for (&family, rows) in &changes.rows {
        let target = image.rows.get_mut(&family).ok_or(Error::Invalid)?;
        for (key, value) in rows {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let old = target.get(key);
            if old == Some(value) {
                continue;
            }
            if let Some(before) = old {
                // No reassignment across cards, rule sets or tenants.
                let fixed = match family {
                    F::UserCards => 34,
                    F::RuleSets => 18,
                    F::Bindings | F::BindingConfirmations => 34,
                    F::RuleSetConfirmations => 18,
                    F::PublicationHeads => 2,
                    _ => return Err(Error::Changed),
                };
                if before.get(..fixed).is_none() || before.get(..fixed) != value.get(..fixed) {
                    return Err(Error::Changed);
                }
                image.byte_count = image
                    .byte_count
                    .checked_sub(before.len())
                    .ok_or(Error::Invalid)?;
            } else {
                if matches!(
                    family,
                    F::UserCards | F::RuleSets | F::PublicationAnchors | F::PublicationHeads
                ) {
                    return Err(Error::Changed);
                }
                index.add(family, key, value, limits.max_bytes)?;
                image.row_count += 1;
                image.byte_count += key.len();
            }
            image.byte_count += value.len();
            if image.row_count > limits.max_rows || image.byte_count > limits.max_bytes {
                return Err(Error::Capacity);
            }
            image.commitment.put(family, key, value, old.is_some())?;
            revisions::changed(revisions, family, key, value)?;
            target.insert(key.clone(), value.clone());
        }
    }
    image.digest = image.commitment.digest();
    core_relations::validate_governance_rows(image, changes, deadline).map_err(|_| Error::Changed)
}

impl ContentMirror {
    /// Install a one-token cache fill into a previously verified, live root.
    /// This path never replaces the root or extends its source deadline.
    pub fn install_session_cache_miss(
        &self,
        expected: &ContentObservation,
        capture: &SessionCacheMissCapture,
        limits: ContentMirrorLimits,
        timeout: Duration,
    ) -> Result<ContentObservation, Error> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) || !self.is_current(expected) {
            return Err(Error::Changed);
        }
        let old = expected.image().ok_or(Error::Changed)?;
        let base = old.checked.ok_or(Error::Changed)?;
        if base.writer != *capture.writer_fingerprint()
            || capture.rows().len() != 4
            || old.get(F::AccessTokenStates, capture.token_id()).is_some()
        {
            return Err(Error::Changed);
        }
        let mut rows = BTreeMap::new();
        for row in capture.rows() {
            let family = row
                .value
                .get(1)
                .copied()
                .and_then(|tag| FAMILIES.iter().copied().find(|family| *family as u8 == tag))
                .ok_or(Error::Invalid)?;
            if rows.insert(family, row).is_some() {
                return Err(Error::Invalid);
            }
        }
        let credential = rows.get(&F::CredentialStates).ok_or(Error::Invalid)?;
        let session_family = rows.get(&F::SessionFamilies).ok_or(Error::Invalid)?;
        let session = rows.get(&F::Sessions).ok_or(Error::Invalid)?;
        let access = rows.get(&F::AccessTokenStates).ok_or(Error::Invalid)?;
        if credential.value.len() != 28
            || session_family.value.len() != 35
            || session.value.len() != 131
            || access.value.len() != 83
            || access.key.as_slice() != capture.token_id()
            || session.value.get(2..18) != session_family.value.get(2..18)
            || session.value.get(66..82) != Some(session_family.key.as_slice())
            || session.value.get(82..98) != Some(credential.key.as_slice())
            || credential.value.get(2..18) != session.value.get(2..18)
            || access.value.get(2..18) != Some(session.key.as_slice())
            || access.value.get(18..34) != Some(session_family.key.as_slice())
        {
            return Err(Error::Invalid);
        }

        let now = Instant::now();
        let source_expiry = old.source_deadline.ok_or(Error::Changed)?;
        let expires = expected
            .version
            .expires_at
            .ok_or(Error::Changed)?
            .min(source_expiry);
        let deadline = now
            .checked_add(timeout)
            .ok_or(Error::Capacity)?
            .min(expires);
        if now >= deadline {
            return Err(Error::Changed);
        }
        let mut image = old.clone();
        let mut revisions = expected.version.revisions.clone();
        for (family, row) in rows {
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            let target = image.rows.get_mut(&family).ok_or(Error::Invalid)?;
            let before = target.get(&row.key).cloned();
            if family == F::AccessTokenStates && before.is_some() {
                return Err(Error::Changed);
            }
            let fixed = match family {
                F::CredentialStates | F::SessionFamilies => 18,
                F::Sessions => 98,
                F::AccessTokenStates => 0,
                _ => return Err(Error::Invalid),
            };
            if let Some(before) = before.as_ref() {
                if family == F::AccessTokenStates || before.get(..fixed) != row.value.get(..fixed) {
                    return Err(Error::Changed);
                }
                if before.as_ref() == row.value {
                    continue;
                }
                image.byte_count = image
                    .byte_count
                    .checked_sub(before.len())
                    .ok_or(Error::Invalid)?;
            } else {
                image.row_count = image.row_count.checked_add(1).ok_or(Error::Capacity)?;
                image.byte_count = image
                    .byte_count
                    .checked_add(row.key.len())
                    .ok_or(Error::Capacity)?;
            }
            image.byte_count = image
                .byte_count
                .checked_add(row.value.len())
                .ok_or(Error::Capacity)?;
            if image.row_count > limits.max_rows || image.byte_count > limits.max_bytes {
                return Err(Error::Capacity);
            }
            image
                .commitment
                .put(family, &row.key, &row.value, before.is_some())?;
            revisions::changed(&mut revisions, family, &row.key, &row.value)?;
            target.insert(row.key.clone(), Arc::from(row.value.as_slice()));
        }
        image.digest = image.commitment.digest();
        let generation = expected
            .generation()
            .checked_add(1)
            .ok_or(Error::Capacity)?;
        let tracking_deadline = now
            .checked_add(Duration::from_secs(5))
            .ok_or(Error::Capacity)?
            .min(deadline);
        self.install(
            expected,
            image,
            revisions,
            generation,
            expires,
            tracking_deadline,
        )
    }

    /// Caller holds a bounded repeatable-read writer transaction and provides
    /// the exact scope set recovered from its authenticated PUBLISHED ledger.
    pub async fn prepare_governance_delta(
        &self,
        expected: ContentObservation,
        tx: &mut Transaction<'_, MySql>,
        req: GovernanceDeltaRequest<'_>,
    ) -> Result<GovernanceDelta, CaptureError> {
        use CaptureError as E;
        if req.scopes.is_empty() || req.scopes.len() > 64 || !self.is_current(&expected) {
            tracing::error!(
                stage = "request_or_root",
                "governance delta preparation failed"
            );
            return Err(E::Invalid);
        }
        let old = expected.image().ok_or_else(|| {
            tracing::error!(
                stage = "missing_base_image",
                "governance delta preparation failed"
            );
            E::Unknown
        })?;
        let base = old.checked.ok_or_else(|| {
            tracing::error!(
                stage = "missing_checked_base",
                "governance delta preparation failed"
            );
            E::Unknown
        })?;
        if base.writer != req.authority.fingerprint()
            || base.key != req.verifier.pinned_key()
            || old.row_count > req.limits.max_rows
            || old.byte_count > req.limits.max_bytes
        {
            tracing::error!(
                stage = "checked_base_binding",
                "governance delta preparation failed"
            );
            return Err(E::Unknown);
        }
        let started = Instant::now();
        let expires = expected
            .version
            .expires_at
            .ok_or_else(|| {
                tracing::error!(stage = "base_expiry", "governance delta preparation failed");
                E::Unknown
            })?
            .min(started + req.limits.ttl);
        let deadline = expires.min(req.deadline);
        let timeout = deadline.checked_duration_since(started).ok_or_else(|| {
            tracing::error!(
                stage = "expired_deadline",
                "governance delta preparation failed"
            );
            E::Unknown
        })?;
        let observed = crate::unified_authority::database_time(tx)
            .await
            .map_err(|_| {
                tracing::warn!(
                    stage = "database_time",
                    "governance delta preparation failed"
                );
                E::Unknown
            })?;
        let changes = collect(tx, &req, old).await.inspect_err(|error| {
            tracing::warn!(stage = "collect", error = ?error, "governance delta preparation failed");
        })?;
        let checks = PublicationChecks {
            anchors: req.anchors,
            verifier: req.verifier,
            budget: req.budget,
            resolve_signed_dynamic: true,
            base_image: Some(old),
        };
        publication_proof::verify(
            tx,
            req.authority,
            &changes,
            &checks,
            observed,
            timeout,
            deadline,
        )
        .await
        .inspect_err(|error| {
            tracing::warn!(stage = "publication_proof", error = ?error, "governance delta preparation failed");
        })?;
        for &scope in req.scopes {
            check_prior(old, &changes, scope, deadline).map_err(|error| {
                tracing::warn!(stage = "check_prior", error = ?error, "governance delta preparation failed");
                E::Unknown
            })?;
        }
        let mut image = old.clone();
        image.source_deadline = Some(expires);
        let mut revisions = expected.version.revisions.clone();
        merge(&mut image, &mut revisions, &changes, req.limits, deadline).map_err(|error| {
            tracing::warn!(stage = "merge", error = ?error, "governance delta preparation failed");
            E::Unknown
        })?;
        core_relations::validate_incremental_publication(
            old, &changes, &image, req.scopes, deadline,
        )
        .map_err(|error| {
            tracing::warn!(stage = "incremental_relations", error = ?error, "governance delta preparation failed");
            E::Unknown
        })?;
        if !self.is_current(&expected) || Instant::now() >= deadline {
            tracing::warn!(
                stage = "root_current",
                "governance delta preparation failed"
            );
            return Err(E::Unknown);
        }
        metrics::histogram!("astral_unified_governance_delta_rows")
            .record(changes.row_count as f64);
        Ok(GovernanceDelta {
            expected,
            image,
            revisions,
            deadline,
            expires,
            sdk: base.sdk,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::CandidateContentRow;
    use super::*;
    use std::time::Duration;

    fn limits() -> ContentMirrorLimits {
        ContentMirrorLimits::new(10000, 1 << 20, Duration::from_secs(60)).unwrap()
    }
    fn sample(version: u8, partial: bool) -> Image {
        let mut rows: BTreeMap<_, Vec<_>> = FAMILIES.into_iter().map(|f| (f, Vec::new())).collect();
        let mut put = |family, key, value| {
            rows.get_mut(&family)
                .unwrap()
                .push(CandidateContentRow { key, value })
        };
        if !partial {
            put(F::Tenants, vec![1; 16], vec![1, F::Tenants as u8, 0, 1]);
            for n in 1..=1024u128 {
                put(
                    F::Users,
                    n.to_be_bytes().to_vec(),
                    vec![1, F::Users as u8, 1],
                );
            }
        }
        let mut rule = vec![1, F::RuleSets as u8];
        rule.extend([1; 16]);
        rule.extend(1u32.to_be_bytes());
        rule.extend([version, 1]);
        rule.extend(u64::from(version).to_be_bytes());
        put(F::RuleSets, vec![2; 16], rule);
        for v in 1..=version {
            let mut key = vec![2; 16];
            key.extend(1u32.to_be_bytes());
            key.push(v);
            put(
                F::RuleSetVersions,
                key,
                vec![1, F::RuleSetVersions as u8, v],
            );
        }
        let mut image = Image::prepare(rows, limits()).unwrap();
        image.policy_index = Some(policy_index::PolicyIndex {
            bytes: 0,
            bindings: Default::default(),
            binding_confirmations: Default::default(),
            rule_confirmations: Default::default(),
            registry: None,
            tenant_tree_generation: None,
        });
        image
    }

    fn sample_scaled(version: u8, users: usize, partial: bool) -> (Image, ContentMirrorLimits) {
        let limits = ContentMirrorLimits::new(
            users + 16,
            users.saturating_mul(32).saturating_add(1 << 20),
            Duration::from_secs(300),
        )
        .unwrap();
        let mut rows: BTreeMap<_, Vec<_>> = FAMILIES.into_iter().map(|f| (f, Vec::new())).collect();
        if !partial {
            rows.get_mut(&F::Tenants)
                .unwrap()
                .push(CandidateContentRow {
                    key: vec![1; 16],
                    value: vec![1, F::Tenants as u8, 0, 1],
                });
            let users_rows = rows.get_mut(&F::Users).unwrap();
            users_rows.reserve(users);
            for n in 1..=users as u128 {
                users_rows.push(CandidateContentRow {
                    key: n.to_be_bytes().to_vec(),
                    value: vec![1, F::Users as u8, 1],
                });
            }
        }
        let mut rule = vec![1, F::RuleSets as u8];
        rule.extend([1; 16]);
        rule.extend(1u32.to_be_bytes());
        rule.push(version);
        rule.push(1);
        rule.extend(u64::from(version).to_be_bytes());
        rows.get_mut(&F::RuleSets)
            .unwrap()
            .push(CandidateContentRow {
                key: vec![2; 16],
                value: rule,
            });
        for current in 1..=version {
            let mut key = vec![2; 16];
            key.extend(1u32.to_be_bytes());
            key.push(current);
            rows.get_mut(&F::RuleSetVersions)
                .unwrap()
                .push(CandidateContentRow {
                    key,
                    value: vec![1, F::RuleSetVersions as u8, current],
                });
        }
        let mut image = Image::prepare(rows, limits).unwrap();
        image.policy_index = Some(policy_index::PolicyIndex {
            bytes: 0,
            bindings: Default::default(),
            binding_confirmations: Default::default(),
            rule_confirmations: Default::default(),
            registry: None,
            tenant_tree_generation: None,
        });
        (image, limits)
    }

    fn session_cache_capture(writer: [u8; 32]) -> SessionCacheMissCapture {
        let (user, identity, card, tenant, family, credential, session, token) = (
            [1; 16], [2; 16], [4; 16], [1; 16], [5; 16], [3; 16], [6; 16], [7; 16],
        );
        let mut credential_value = vec![1, F::CredentialStates as u8];
        credential_value.extend(user);
        credential_value.push(1);
        credential_value.extend(1u64.to_be_bytes());
        credential_value.push(0);
        let mut family_value = vec![1, F::SessionFamilies as u8];
        family_value.extend(user);
        family_value.extend(1u64.to_be_bytes());
        family_value.push(1);
        family_value.extend(2_000_000_000i64.to_be_bytes());
        let mut session_value = vec![1, F::Sessions as u8];
        for id in [user, identity, card, tenant, family, credential] {
            session_value.extend(id);
        }
        for _ in 0..3 {
            session_value.extend(1u64.to_be_bytes());
        }
        session_value.push(1);
        session_value.extend(2_000_000_000i64.to_be_bytes());
        let mut access_value = vec![1, F::AccessTokenStates as u8];
        access_value.extend(session);
        access_value.extend(family);
        access_value.extend([8; 32]);
        access_value.extend(1u64.to_be_bytes());
        access_value.push(1);
        access_value.extend(2_000_000_000i64.to_be_bytes());
        SessionCacheMissCapture {
            token_id: token,
            rows: vec![
                CandidateContentRow {
                    key: credential.to_vec(),
                    value: credential_value,
                },
                CandidateContentRow {
                    key: family.to_vec(),
                    value: family_value,
                },
                CandidateContentRow {
                    key: session.to_vec(),
                    value: session_value,
                },
                CandidateContentRow {
                    key: token.to_vec(),
                    value: access_value,
                },
            ],
            writer_fingerprint: writer,
        }
    }

    #[test]
    fn session_cache_miss_merges_four_rows_without_rebuilding_the_root() {
        let mirror = ContentMirror::new();
        let writer = [31; 32];
        let mut base_image = sample(1, false);
        base_image.checked = Some(CheckedBase {
            writer,
            key: [32; 32],
            sdk: 0,
        });
        base_image.source_deadline = Some(Instant::now() + Duration::from_secs(30));
        let base = mirror.publish(&mirror.observe(), base_image).unwrap();
        let users = base.image().unwrap().rows[&F::Users].clone();
        let expires = base.version.expires_at;
        let next = mirror
            .install_session_cache_miss(
                &base,
                &session_cache_capture(writer),
                limits(),
                Duration::from_secs(5),
            )
            .unwrap();
        let image = next.image().unwrap();
        assert!(image.rows[&F::Users].ptr_eq(&users));
        assert!(image.get(F::AccessTokenStates, &[7; 16]).is_some());
        assert_eq!(next.version.expires_at, expires);
        assert_eq!(image.row_count(), base.image().unwrap().row_count() + 4);
        assert!(mirror.is_current(&next));
    }

    #[test]
    fn session_cache_miss_requires_a_verified_unexpired_base() {
        let mirror = ContentMirror::new();
        let mut base_image = sample(1, false);
        base_image.source_deadline = Some(Instant::now() + Duration::from_secs(30));
        let base = mirror.publish(&mirror.observe(), base_image).unwrap();
        assert!(matches!(
            mirror.install_session_cache_miss(
                &base,
                &session_cache_capture([31; 32]),
                limits(),
                Duration::from_secs(5),
            ),
            Err(Error::Changed)
        ));
    }

    #[test]
    #[ignore = "manual large-scale in-memory mirror benchmark"]
    fn large_mirror_incremental_apply_benchmark() {
        for users in [100_000, 250_000] {
            let build_started = Instant::now();
            let (base, limits) = sample_scaled(1, users, false);
            let base_build = build_started.elapsed();
            let (patch, _) = sample_scaled(2, 0, true);

            let mut incremental = base.clone();
            let mut revisions = revisions::Revisions::default();
            let incremental_started = Instant::now();
            merge(
                &mut incremental,
                &mut revisions,
                &patch,
                limits,
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
            let incremental_apply = incremental_started.elapsed();

            let rebuild_started = Instant::now();
            let (rebuilt, _) = sample_scaled(2, users, false);
            let full_rebuild = rebuild_started.elapsed();
            assert!(incremental.exactly_matches(&rebuilt));
            let ratio = full_rebuild.as_secs_f64() / incremental_apply.as_secs_f64();
            println!(
                "users={users} rows={} baseline_build_us={} incremental_apply_us={} full_rebuild_us={} rebuild_to_incremental_ratio={ratio:.2}",
                base.row_count,
                base_build.as_micros(),
                incremental_apply.as_micros(),
                full_rebuild.as_micros(),
            );
            std::hint::black_box((&incremental, &rebuilt));
        }
    }

    #[test]
    fn incremental_version_matches_cold_image_shares_users_and_rejects_stale_install() {
        let mirror = ContentMirror::new();
        let base = mirror.publish(&mirror.observe(), sample(1, false)).unwrap();
        let unchanged = mirror
            .observe_scoped_content(
                base.clone(),
                &[(F::Users, 1u128.to_be_bytes().to_vec())],
                &[],
            )
            .unwrap();
        let changed = mirror
            .observe_scoped_content(base.clone(), &[(F::RuleSets, vec![2; 16])], &[])
            .unwrap();
        let old = base.image().unwrap();
        let mut image = old.clone();
        let mut revisions = base.version.revisions.clone();
        let deadline = Instant::now() + Duration::from_secs(5);
        merge(
            &mut image,
            &mut revisions,
            &sample(2, true),
            limits(),
            deadline,
        )
        .unwrap();
        assert!(image.exactly_matches(&sample(2, false)));
        assert!(old.exactly_matches(&sample(1, false)));
        assert!(image.rows[&F::Users].ptr_eq(&old.rows[&F::Users]));
        let install = || {
            GovernanceDelta {
                expected: base.clone(),
                image: image.clone(),
                revisions: revisions.clone(),
                deadline,
                expires: base.version.expires_at.unwrap(),
                sdk: 0,
            }
            .install(&mirror)
        };
        let updated = install().unwrap();
        assert_eq!(updated.version.expires_at, base.version.expires_at);
        assert!(mirror.scoped_content_is_current(&unchanged));
        assert!(!mirror.scoped_content_is_current(&changed));
        assert!(matches!(install(), Err(Error::Changed)));
        assert!(mirror.is_current(&updated));
    }

    #[test]
    fn immutable_history_cannot_be_rewritten() {
        let mut image = sample(1, false);
        let mut patch = sample(2, true);
        let versions = patch.rows.get_mut(&F::RuleSetVersions).unwrap();
        let k = versions.keys().next().unwrap().clone();
        versions.insert(k, vec![1, F::RuleSetVersions as u8, 9].into());
        assert_eq!(
            merge(
                &mut image,
                &mut revisions::Revisions::default(),
                &patch,
                limits(),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(Error::Changed)
        );
    }
}
