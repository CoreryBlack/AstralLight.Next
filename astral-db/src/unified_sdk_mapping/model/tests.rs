use super::*;

use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;

fn id(value: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([value; 16])
}

fn key() -> SigningKey {
    let mut seed = [0; 32];
    seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    SigningKey::from_bytes(&seed)
}

fn subject() -> SdkMappingRecord {
    SdkMappingRecord {
        app_id: "sample_app".into(),
        generation: NonZeroU64::new(4).unwrap(),
        state: SdkMappingState::Active,
        valid_until: 200,
        operation_id: id(5),
        value: SdkMappingValue::Subject {
            scope_tenant_id: id(6),
            issuer: "issuer.example".into(),
            subject: "subject-1".into(),
            user_id: id(7),
            identity_card_id: id(8),
        },
    }
}

fn material(record: SdkMappingRecord, authority: &UnifiedDatabaseAuthority) -> SdkMappingAdmission {
    let target_tenant_id = match &record.value {
        SdkMappingValue::Application { .. } => id(12),
        SdkMappingValue::Subject {
            scope_tenant_id, ..
        } => *scope_tenant_id,
        SdkMappingValue::Tenant { tenant_id, .. } => *tenant_id,
    };
    SdkMappingAdmission {
        record,
        actor: CandidateIdentity {
            user_id: id(9),
            identity_card_id: id(10),
            user_card_id: id(11),
            tenant_id: id(12),
        },
        target_tenant_id,
        scope_id: id(13),
        database_fingerprint: authority.fingerprint(),
        scope_digest: [14; 32],
        request_digest: [15; 32],
        decisions_digest: [16; 32],
        issued_at: 100,
        valid_until: 110,
        recorded_at: 101,
    }
}

fn signed(material: SdkMappingAdmission, key: &SigningKey) -> SignedSdkMappingAdmission {
    SignedSdkMappingAdmission {
        signature: key.sign(&material.signature_message().unwrap()).to_bytes(),
        material,
    }
}

#[test]
fn history_key_binds_exact_scope_and_survives_value_changes() {
    let original = subject();
    let key = original.key_digest().unwrap();
    let mut next = original.clone();
    next.generation = NonZeroU64::new(5).unwrap();
    next.operation_id = id(22);
    next.state = SdkMappingState::Revoked;
    next.valid_until = 300;
    if let SdkMappingValue::Subject {
        user_id,
        identity_card_id,
        ..
    } = &mut next.value
    {
        *user_id = id(23);
        *identity_card_id = id(24);
    }
    assert_eq!(next.key_digest().unwrap(), key);
    for field in 0..4 {
        let mut other = original.clone();
        match field {
            0 => other.app_id = "other_app".into(),
            1 => {
                if let SdkMappingValue::Subject {
                    scope_tenant_id, ..
                } = &mut other.value
                {
                    *scope_tenant_id = id(25);
                }
            }
            2 => {
                if let SdkMappingValue::Subject { issuer, .. } = &mut other.value {
                    *issuer = "other.issuer".into();
                }
            }
            3 => {
                if let SdkMappingValue::Subject { subject, .. } = &mut other.value {
                    *subject = "subject-2".into();
                }
            }
            _ => unreachable!(),
        }
        assert_ne!(other.key_digest().unwrap(), key, "field {field}");
    }
    let mut tenant = original.clone();
    tenant.value = SdkMappingValue::Tenant {
        external_tenant_id: "subject-1".into(),
        tenant_id: id(6),
    };
    assert_ne!(tenant.key_digest().unwrap(), key);
    let mut app = original;
    app.value = SdkMappingValue::Application {
        registration_digest: [1; 32],
    };
    assert_ne!(app.key_digest().unwrap(), tenant.key_digest().unwrap());
}

#[test]
fn pinned_signature_binds_mapping_scope_actor_and_governance_evidence() {
    let authority = UnifiedDatabaseAuthority::new(id(1), "isolated_test".into()).unwrap();
    let signer = key();
    let verifier =
        SdkMappingAdmissionVerifier::new(authority.clone(), signer.verifying_key().to_bytes())
            .unwrap();
    let signed = signed(material(subject(), &authority), &signer);
    let verified = verifier.verify(&signed, 102).unwrap();
    assert_eq!(verified.record(), &signed.material.record);
    assert_eq!(
        *verified.record_digest(),
        signed.material.record.digest().unwrap()
    );
    for field in 0..9 {
        let mut changed = signed.clone();
        match field {
            0 => changed.material.record.generation = NonZeroU64::new(5).unwrap(),
            1 => changed.material.record.valid_until += 1,
            2 => changed.material.actor.user_id = id(20),
            3 => changed.material.scope_digest[0] ^= 1,
            4 => changed.material.request_digest[0] ^= 1,
            5 => changed.material.decisions_digest[0] ^= 1,
            6 => changed.material.record.operation_id = id(21),
            7 => changed.material.recorded_at += 1,
            8 => changed.signature[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(verifier.verify(&changed, 102).is_err(), "field {field}");
    }
    let wrong_key = key();
    let wrong =
        SdkMappingAdmissionVerifier::new(authority.clone(), wrong_key.verifying_key().to_bytes())
            .unwrap();
    assert!(matches!(
        wrong.verify(&signed, 102),
        Err(SdkMappingAdmissionError::Conflict)
    ));
    let other_authority = UnifiedDatabaseAuthority::new(id(2), "isolated_test".into()).unwrap();
    let wrong =
        SdkMappingAdmissionVerifier::new(other_authority, signer.verifying_key().to_bytes())
            .unwrap();
    assert!(matches!(
        wrong.verify(&signed, 102),
        Err(SdkMappingAdmissionError::Conflict)
    ));
}

#[test]
fn mapping_scope_and_lifetime_are_fail_closed() {
    let authority = UnifiedDatabaseAuthority::new(id(1), "isolated_test".into()).unwrap();
    let signer = key();
    let verifier =
        SdkMappingAdmissionVerifier::new(authority.clone(), signer.verifying_key().to_bytes())
            .unwrap();
    let admitted = signed(material(subject(), &authority), &signer);
    assert!(matches!(
        verifier.verify(&admitted, 100),
        Err(SdkMappingAdmissionError::Inactive)
    ));
    assert!(matches!(
        verifier.verify(&admitted, 200),
        Err(SdkMappingAdmissionError::Inactive)
    ));
    let mut invalid_scope = material(subject(), &authority);
    invalid_scope.target_tenant_id = id(30);
    assert!(matches!(
        invalid_scope.signature_message(),
        Err(SdkMappingAdmissionError::Conflict)
    ));
    let mut disabled = subject();
    disabled.state = SdkMappingState::Disabled;
    let disabled = signed(material(disabled, &authority), &signer);
    assert!(matches!(
        verifier.verify(&disabled, 102),
        Err(SdkMappingAdmissionError::Inactive)
    ));
    assert!(verifier.verify_committed(&disabled, 102).is_ok());
    assert!(verifier.verify_committed(&admitted, 200).is_ok());
    let mut invalid = subject();
    if let SdkMappingValue::Subject { issuer, .. } = &mut invalid.value {
        *issuer = " issuer-with-space".into();
    }
    assert!(matches!(
        invalid.canonical_bytes(),
        Err(SdkMappingAdmissionError::Invalid)
    ));
}

#[test]
fn canonical_bytes_distinguish_kinds_apps_tenants_and_external_values() {
    let original = subject();
    let mut alternate = original.clone();
    alternate.app_id = "other_app".into();
    assert_ne!(original.digest().unwrap(), alternate.digest().unwrap());
    alternate = original.clone();
    if let SdkMappingValue::Subject {
        scope_tenant_id, ..
    } = &mut alternate.value
    {
        *scope_tenant_id = id(20);
    }
    assert_ne!(original.digest().unwrap(), alternate.digest().unwrap());
    alternate = original.clone();
    if let SdkMappingValue::Subject { subject, .. } = &mut alternate.value {
        *subject = "Subject-1".into();
    }
    assert_ne!(original.digest().unwrap(), alternate.digest().unwrap());
    let app = SdkMappingRecord {
        value: SdkMappingValue::Application {
            registration_digest: [22; 32],
        },
        ..original.clone()
    };
    let tenant = SdkMappingRecord {
        value: SdkMappingValue::Tenant {
            external_tenant_id: "tenant-a".into(),
            tenant_id: id(6),
        },
        ..original.clone()
    };
    assert_ne!(app.digest().unwrap(), tenant.digest().unwrap());
    assert_ne!(tenant.digest().unwrap(), original.digest().unwrap());
}
