//! Read exact current mapping rows and their correlated signed audit records.

use std::num::NonZeroU64;

use astral_types::unified_authorization::{AuthorizationId, CandidateIdentity};
use sqlx::{mysql::MySqlRow, MySql, Row, Transaction};

use super::{
    model::{
        SdkMappingAdmission, SdkMappingAdmissionVerifier, SdkMappingRecord, SdkMappingState,
        SdkMappingValue, SignedSdkMappingAdmission, VerifiedSdkMapping,
    },
    reader::SdkMappingCaptureError as Error,
};

fn bytes<const N: usize>(value: Vec<u8>) -> Result<[u8; N], Error> {
    value.try_into().map_err(|_| Error::Conflict)
}

fn id(value: Vec<u8>) -> Result<AuthorizationId, Error> {
    let value = bytes::<16>(value)?;
    if value == [0; 16] {
        return Err(Error::Conflict);
    }
    Ok(AuthorizationId::from_bytes(value))
}

fn text(value: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(value).map_err(|_| Error::Conflict)
}

fn state(value: Vec<u8>) -> Result<SdkMappingState, Error> {
    match value.as_slice() {
        b"ACTIVE" => Ok(SdkMappingState::Active),
        b"DISABLED" => Ok(SdkMappingState::Disabled),
        b"REVOKED" => Ok(SdkMappingState::Revoked),
        _ => Err(Error::Conflict),
    }
}

fn generation(value: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(value)
        .filter(|value| value.get() != u64::MAX)
        .ok_or(Error::Conflict)
}

async fn admitted(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    record: SdkMappingRecord,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    verified(tx, verifier, record, observed_at, false).await
}

/// Requires an independently held lock on the source key and history range.
/// The returned before-image may be inactive and is never an authorization.
pub(super) async fn committed(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    record: SdkMappingRecord,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    verified(tx, verifier, record, observed_at, true).await
}

/// Read-only before-image verification in the caller's single consistent
/// snapshot. This conveys no row lock or permission to use the mapping.
pub(super) async fn committed_in_snapshot(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    record: SdkMappingRecord,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    verified(tx, verifier, record, observed_at, true).await
}

async fn verified(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    record: SdkMappingRecord,
    observed_at: i64,
    allow_inactive: bool,
) -> Result<VerifiedSdkMapping, Error> {
    let key_digest = record.key_digest().map_err(|_| Error::Conflict)?;
    let row = sqlx::query("SELECT c.app_id,c.kind,c.record_bytes,c.record_digest,c.actor_user_id,c.actor_identity_card_id,c.actor_user_card_id,c.actor_tenant_id,c.target_tenant_id,c.scope_id,c.database_fingerprint,c.scope_digest,c.request_digest,c.decisions_digest,c.issued_at,c.valid_until,c.recorded_at,c.signature,h.generation AS history_generation,h.operation_id AS history_operation,h.record_digest AS history_record_digest,h.scope_bytes AS history_scope_bytes FROM unified_auth_sdk_mapping_change c LEFT JOIN unified_auth_sdk_mapping_history h ON h.key_digest=? AND h.generation=(SELECT MAX(h2.generation) FROM unified_auth_sdk_mapping_history h2 WHERE h2.key_digest=?) WHERE c.operation_id=?")
        .bind(key_digest.as_slice()).bind(key_digest.as_slice())
        .bind(record.operation_id.as_bytes().as_slice()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Incomplete)?;
    let app_id: Vec<u8> = row.try_get("app_id").map_err(|_| Error::Unknown)?;
    let kind: Vec<u8> = row.try_get("kind").map_err(|_| Error::Unknown)?;
    let stored: Vec<u8> = row.try_get("record_bytes").map_err(|_| Error::Unknown)?;
    let digest: [u8; 32] = bytes(row.try_get("record_digest").map_err(|_| Error::Unknown)?)?;
    let history_generation: Option<u64> = row
        .try_get("history_generation")
        .map_err(|_| Error::Unknown)?;
    let history_operation: Option<Vec<u8>> = row
        .try_get("history_operation")
        .map_err(|_| Error::Unknown)?;
    let history_digest: Option<Vec<u8>> = row
        .try_get("history_record_digest")
        .map_err(|_| Error::Unknown)?;
    let history_scope: Option<Vec<u8>> = row
        .try_get("history_scope_bytes")
        .map_err(|_| Error::Unknown)?;
    if app_id != record.app_id.as_bytes()
        || kind != record.value.kind().as_str().as_bytes()
        || stored != record.canonical_bytes().map_err(|_| Error::Conflict)?
        || digest != record.digest().map_err(|_| Error::Conflict)?
        || history_generation != Some(record.generation.get())
        || history_operation.as_deref() != Some(record.operation_id.as_bytes().as_slice())
        || history_digest.as_deref() != Some(digest.as_slice())
    {
        return Err(Error::Conflict);
    }
    let material = SdkMappingAdmission {
        record,
        actor: CandidateIdentity {
            user_id: id(row.try_get("actor_user_id").map_err(|_| Error::Unknown)?)?,
            identity_card_id: id(row
                .try_get("actor_identity_card_id")
                .map_err(|_| Error::Unknown)?)?,
            user_card_id: id(row
                .try_get("actor_user_card_id")
                .map_err(|_| Error::Unknown)?)?,
            tenant_id: id(row.try_get("actor_tenant_id").map_err(|_| Error::Unknown)?)?,
        },
        target_tenant_id: id(row
            .try_get("target_tenant_id")
            .map_err(|_| Error::Unknown)?)?,
        scope_id: id(row.try_get("scope_id").map_err(|_| Error::Unknown)?)?,
        database_fingerprint: bytes(
            row.try_get("database_fingerprint")
                .map_err(|_| Error::Unknown)?,
        )?,
        scope_digest: bytes(row.try_get("scope_digest").map_err(|_| Error::Unknown)?)?,
        request_digest: bytes(row.try_get("request_digest").map_err(|_| Error::Unknown)?)?,
        decisions_digest: bytes(
            row.try_get("decisions_digest")
                .map_err(|_| Error::Unknown)?,
        )?,
        issued_at: row.try_get("issued_at").map_err(|_| Error::Unknown)?,
        valid_until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        recorded_at: row.try_get("recorded_at").map_err(|_| Error::Unknown)?,
    };
    if !history_scope
        .as_deref()
        .is_some_and(|scope| super::locked::scope_matches_admission(scope, &material))
    {
        return Err(Error::Conflict);
    }
    let signature = bytes(row.try_get("signature").map_err(|_| Error::Unknown)?)?;
    let signed = SignedSdkMappingAdmission {
        material,
        signature,
    };
    let result = if allow_inactive {
        verifier.verify_committed(&signed, observed_at)
    } else {
        verifier.verify(&signed, observed_at)
    };
    result.map_err(|error| match error {
        super::SdkMappingAdmissionError::Inactive => Error::Incomplete,
        super::SdkMappingAdmissionError::Invalid | super::SdkMappingAdmissionError::Conflict => {
            Error::Conflict
        }
    })
}

pub(super) async fn application(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    app_id: &str,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    let row = sqlx::query("SELECT app_id,registration_digest,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_application WHERE app_id=?")
        .bind(app_id.as_bytes()).fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?
        .ok_or(Error::Incomplete)?;
    let record = decode_application(&row, app_id)?;
    admitted(tx, verifier, record, observed_at).await
}

pub(super) fn decode_application(row: &MySqlRow, app_id: &str) -> Result<SdkMappingRecord, Error> {
    let record = SdkMappingRecord {
        app_id: text(row.try_get("app_id").map_err(|_| Error::Unknown)?)?,
        generation: generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?,
        state: state(row.try_get("mapping_state").map_err(|_| Error::Unknown)?)?,
        valid_until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        operation_id: id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?,
        value: SdkMappingValue::Application {
            registration_digest: bytes(
                row.try_get("registration_digest")
                    .map_err(|_| Error::Unknown)?,
            )?,
        },
    };
    if record.app_id != app_id {
        return Err(Error::Conflict);
    }
    Ok(record)
}

pub(super) async fn subject(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    app_id: &str,
    scope: AuthorizationId,
    issuer: &str,
    subject: &str,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    let row = sqlx::query("SELECT app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_subject WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=?")
        .bind(app_id.as_bytes()).bind(scope.as_bytes().as_slice()).bind(issuer.as_bytes()).bind(subject.as_bytes())
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Incomplete)?;
    let record = decode_subject(&row, app_id, scope, issuer, subject)?;
    admitted(tx, verifier, record, observed_at).await
}

pub(super) fn decode_subject(
    row: &MySqlRow,
    app_id: &str,
    scope: AuthorizationId,
    issuer: &str,
    subject: &str,
) -> Result<SdkMappingRecord, Error> {
    let actual_app = text(row.try_get("app_id").map_err(|_| Error::Unknown)?)?;
    let actual_scope = id(row.try_get("scope_tenant_id").map_err(|_| Error::Unknown)?)?;
    let actual_issuer = text(row.try_get("issuer").map_err(|_| Error::Unknown)?)?;
    let actual_subject = text(row.try_get("subject").map_err(|_| Error::Unknown)?)?;
    if actual_app != app_id
        || actual_scope != scope
        || actual_issuer != issuer
        || actual_subject != subject
    {
        return Err(Error::Conflict);
    }
    let record = SdkMappingRecord {
        app_id: actual_app,
        generation: generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?,
        state: state(row.try_get("mapping_state").map_err(|_| Error::Unknown)?)?,
        valid_until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        operation_id: id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?,
        value: SdkMappingValue::Subject {
            scope_tenant_id: actual_scope,
            issuer: actual_issuer,
            subject: actual_subject,
            user_id: id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?,
            identity_card_id: id(row
                .try_get("identity_card_id")
                .map_err(|_| Error::Unknown)?)?,
        },
    };
    Ok(record)
}

pub(super) async fn tenant(
    tx: &mut Transaction<'_, MySql>,
    verifier: &SdkMappingAdmissionVerifier,
    app_id: &str,
    external_tenant: &str,
    observed_at: i64,
) -> Result<VerifiedSdkMapping, Error> {
    let row = sqlx::query("SELECT app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=?")
        .bind(app_id.as_bytes()).bind(external_tenant.as_bytes()).fetch_optional(&mut **tx).await
        .map_err(|_| Error::Unknown)?.ok_or(Error::Incomplete)?;
    let record = decode_tenant(&row, app_id, external_tenant)?;
    admitted(tx, verifier, record, observed_at).await
}

pub(super) fn decode_tenant(
    row: &MySqlRow,
    app_id: &str,
    external_tenant: &str,
) -> Result<SdkMappingRecord, Error> {
    let actual_app = text(row.try_get("app_id").map_err(|_| Error::Unknown)?)?;
    let actual_external = text(
        row.try_get("external_tenant_id")
            .map_err(|_| Error::Unknown)?,
    )?;
    if actual_app != app_id || actual_external != external_tenant {
        return Err(Error::Conflict);
    }
    let record = SdkMappingRecord {
        app_id: actual_app,
        generation: generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?,
        state: state(row.try_get("mapping_state").map_err(|_| Error::Unknown)?)?,
        valid_until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
        operation_id: id(row.try_get("operation_id").map_err(|_| Error::Unknown)?)?,
        value: SdkMappingValue::Tenant {
            external_tenant_id: actual_external,
            tenant_id: id(row.try_get("tenant_id").map_err(|_| Error::Unknown)?)?,
        },
    };
    Ok(record)
}

/// Lock the exact source key (including its missing-key gap) for governance.
/// This is a raw before-image until `committed` verifies history and signature.
pub(super) async fn lock_current(
    tx: &mut Transaction<'_, MySql>,
    requested: &SdkMappingRecord,
) -> Result<Option<SdkMappingRecord>, Error> {
    lock_current_with_mode(tx, requested, true).await
}

/// Shared source locks need only SELECT on MySQL 8.0.22+; they still block
/// governed updates and deletes until this caller's transaction ends.
pub(super) async fn share_current(
    tx: &mut Transaction<'_, MySql>,
    requested: &SdkMappingRecord,
) -> Result<Option<SdkMappingRecord>, Error> {
    lock_current_with_mode(tx, requested, false).await
}

async fn lock_current_with_mode(
    tx: &mut Transaction<'_, MySql>,
    requested: &SdkMappingRecord,
    exclusive: bool,
) -> Result<Option<SdkMappingRecord>, Error> {
    let app_id = requested.app_id.as_str();
    match &requested.value {
        SdkMappingValue::Application { .. } => {
            let query = if exclusive {
                "SELECT app_id,registration_digest,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_application WHERE app_id=? FOR UPDATE"
            } else {
                "SELECT app_id,registration_digest,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_application WHERE app_id=? FOR SHARE"
            };
            let row = sqlx::query(query)
                .bind(app_id.as_bytes())
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| Error::Unknown)?;
            row.as_ref()
                .map(|row| decode_application(row, app_id))
                .transpose()
        }
        SdkMappingValue::Subject {
            scope_tenant_id,
            issuer,
            subject,
            ..
        } => {
            let query = if exclusive {
                "SELECT app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_subject WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=? FOR UPDATE"
            } else {
                "SELECT app_id,scope_tenant_id,issuer,subject,user_id,identity_card_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_subject WHERE app_id=? AND scope_tenant_id=? AND issuer=? AND subject=? FOR SHARE"
            };
            let row = sqlx::query(query)
                .bind(app_id.as_bytes())
                .bind(scope_tenant_id.as_bytes().as_slice())
                .bind(issuer.as_bytes())
                .bind(subject.as_bytes())
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| Error::Unknown)?;
            row.as_ref()
                .map(|row| decode_subject(row, app_id, *scope_tenant_id, issuer, subject))
                .transpose()
        }
        SdkMappingValue::Tenant {
            external_tenant_id, ..
        } => {
            let query = if exclusive {
                "SELECT app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=? FOR UPDATE"
            } else {
                "SELECT app_id,external_tenant_id,tenant_id,generation,mapping_state,valid_until,operation_id FROM unified_auth_sdk_mapping_tenant WHERE app_id=? AND external_tenant_id=? FOR SHARE"
            };
            let row = sqlx::query(query)
                .bind(app_id.as_bytes())
                .bind(external_tenant_id.as_bytes())
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| Error::Unknown)?;
            row.as_ref()
                .map(|row| decode_tenant(row, app_id, external_tenant_id))
                .transpose()
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct IdentityObservation {
    pub user_id: AuthorizationId,
    pub card_id: AuthorizationId,
    pub(super) generation: NonZeroU64,
    user_state: String,
    card_state: String,
    valid_from: Option<i64>,
    pub valid_until: Option<i64>,
}

/// Acquire user then identity-card locks in the same order as session owners.
/// Inactive owner identities are valid only when the locked facts still match.
pub(super) async fn share_identity_matches(
    tx: &mut Transaction<'_, MySql>,
    expected: &IdentityObservation,
) -> Result<(), Error> {
    let user = sqlx::query("SELECT user_id,user_state FROM memory_user WHERE user_id=? FOR SHARE")
        .bind(expected.user_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Incomplete)?;
    if id(user.try_get("user_id").map_err(|_| Error::Unknown)?)? != expected.user_id
        || user
            .try_get::<Vec<u8>, _>("user_state")
            .map_err(|_| Error::Unknown)?
            != expected.user_state.as_bytes()
    {
        return Err(Error::Conflict);
    }
    let card = sqlx::query("SELECT user_id,identity_card_id,generation,identity_state,valid_from,valid_until FROM memory_identity_card WHERE identity_card_id=? AND user_id=? FOR SHARE")
        .bind(expected.card_id.as_bytes().as_slice())
        .bind(expected.user_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unknown)?
        .ok_or(Error::Incomplete)?;
    if id(card.try_get("user_id").map_err(|_| Error::Unknown)?)? != expected.user_id
        || id(card
            .try_get("identity_card_id")
            .map_err(|_| Error::Unknown)?)?
            != expected.card_id
        || generation(card.try_get("generation").map_err(|_| Error::Unknown)?)?
            != expected.generation
        || card
            .try_get::<Vec<u8>, _>("identity_state")
            .map_err(|_| Error::Unknown)?
            != expected.card_state.as_bytes()
        || card
            .try_get::<Option<i64>, _>("valid_from")
            .map_err(|_| Error::Unknown)?
            != expected.valid_from
        || card
            .try_get::<Option<i64>, _>("valid_until")
            .map_err(|_| Error::Unknown)?
            != expected.valid_until
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl IdentityObservation {
    pub(super) fn from_replica(
        root: &crate::unified_rollback_request_guard::replica::PublishedReplica,
        user_id: AuthorizationId,
        card_id: AuthorizationId,
    ) -> Result<Self, Error> {
        let (g, u, c, valid_from, valid_until) = root
            .root()
            .sdk_identity(user_id, card_id)
            .map_err(|_| Error::Incomplete)?;
        let label = |active| {
            if active {
                "ACTIVE".to_owned()
            } else {
                "INACTIVE".to_owned()
            }
        };
        Ok(Self {
            user_id,
            card_id,
            generation: NonZeroU64::new(g).ok_or(Error::Incomplete)?,
            user_state: label(u),
            card_state: label(c),
            valid_from,
            valid_until,
        })
    }
    pub fn active_at(&self, at: i64) -> bool {
        self.user_state == "ACTIVE"
            && self.card_state == "ACTIVE"
            && self.valid_from.is_none_or(|from| from <= at)
            && self.valid_until.is_none_or(|until| at < until)
    }

    pub fn hash_into(&self, hash: &mut sha2::Sha256) {
        use sha2::Digest;
        hash.update(self.user_id.as_bytes());
        hash.update(self.card_id.as_bytes());
        hash.update(self.generation.get().to_be_bytes());
        for value in [self.user_state.as_bytes(), self.card_state.as_bytes()] {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value);
        }
        for value in [self.valid_from, self.valid_until] {
            match value {
                Some(value) => {
                    hash.update([1]);
                    hash.update(value.to_be_bytes());
                }
                None => hash.update([0]),
            }
        }
    }
}

pub(super) async fn identity(
    tx: &mut Transaction<'_, MySql>,
    user_id: AuthorizationId,
    card_id: AuthorizationId,
) -> Result<IdentityObservation, Error> {
    let row = sqlx::query("SELECT i.user_id,i.identity_card_id,i.generation,i.identity_state,i.valid_from,i.valid_until,u.user_state FROM memory_identity_card i JOIN memory_user u ON u.user_id=i.user_id WHERE i.user_id=? AND i.identity_card_id=?")
        .bind(user_id.as_bytes().as_slice()).bind(card_id.as_bytes().as_slice())
        .fetch_optional(&mut **tx).await.map_err(|_| Error::Unknown)?.ok_or(Error::Incomplete)?;
    let observed = IdentityObservation {
        user_id: id(row.try_get("user_id").map_err(|_| Error::Unknown)?)?,
        card_id: id(row
            .try_get("identity_card_id")
            .map_err(|_| Error::Unknown)?)?,
        generation: generation(row.try_get("generation").map_err(|_| Error::Unknown)?)?,
        user_state: text(row.try_get("user_state").map_err(|_| Error::Unknown)?)?,
        card_state: text(row.try_get("identity_state").map_err(|_| Error::Unknown)?)?,
        valid_from: row.try_get("valid_from").map_err(|_| Error::Unknown)?,
        valid_until: row.try_get("valid_until").map_err(|_| Error::Unknown)?,
    };
    if observed.user_id != user_id
        || observed.card_id != card_id
        || !matches!(observed.user_state.as_str(), "ACTIVE" | "DISABLED")
        || !matches!(
            observed.card_state.as_str(),
            "ACTIVE" | "DISABLED" | "REVOKED"
        )
        || observed
            .valid_from
            .zip(observed.valid_until)
            .is_some_and(|(from, until)| from >= until)
    {
        return Err(Error::Conflict);
    }
    Ok(observed)
}
