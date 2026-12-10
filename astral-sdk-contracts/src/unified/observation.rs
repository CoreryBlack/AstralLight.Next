//! Request-bound provenance for SDK business operation observations.
use super::*;

/// One recovery query; the lookup remains stable while the nonce changes for
/// every dispatch. The nonce is not an authorization credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnifiedSdkBusinessRecoveryRequest {
    pub lookup: UnifiedSdkBusinessRecoveryLookup,
    pub operation_digest: String,
    pub original_request_digest: String,
    pub nonce: String,
}

impl UnifiedSdkBusinessRecoveryRequest {
    pub fn new(
        lookup: UnifiedSdkBusinessRecoveryLookup,
        operation_digest: &str,
        original_request_digest: &str,
        nonce: [u8; 16],
    ) -> Result<Self, ContractError> {
        if nonce == [0; 16] {
            return Err(invalid("recovery_nonce", "invalid nonce"));
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(32);
        for byte in nonce {
            encoded.push(HEX[usize::from(byte >> 4)] as char);
            encoded.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        let nonce = encoded;
        let request = Self {
            lookup,
            operation_digest: operation_digest.to_owned(),
            original_request_digest: original_request_digest.to_owned(),
            nonce,
        };
        request.validate()?;
        Ok(request)
    }
    pub fn validate(&self) -> Result<(), ContractError> {
        self.lookup.validate()?;
        validate_digest(&self.operation_digest, "operation_digest")?;
        validate_digest(&self.original_request_digest, "original_request_digest")?;
        if self.nonce.len() != 32
            || self
                .nonce
                .bytes()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
            || self.nonce.bytes().all(|b| b == b'0')
        {
            return Err(invalid("recovery_nonce", "invalid nonce"));
        }
        Ok(())
    }
}

/// A bounded historical observation signed for one exact request and route.
/// This is neither a current permission nor a proof of original commit time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedUnifiedSdkBusinessObservation {
    pub key_id: String,
    pub path: String,
    pub request_digest: String,
    pub observation: UnifiedSdkBusinessRecoveryObservation,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature: String,
}

/// One audited DENY bound to the precise transported business request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedUnifiedSdkBusinessDenial {
    pub key_id: String,
    pub path: String,
    pub request_digest: String,
    pub audit_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature: String,
}

fn denial_signing_bytes(value: &SignedUnifiedSdkBusinessDenial) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(&value.key_id, "key_id", 64)?;
    validate_digest(&value.request_digest, "request_digest")?;
    if !matches!(
        value.path.as_str(),
        UNIFIED_SDK_WRITE_EXECUTION_PATH | UNIFIED_SDK_READ_EXECUTION_PATH
    ) || !canonical_read_audit_id(&value.audit_id)
        || value.issued_at_ms == 0
        || value.expires_at_ms <= value.issued_at_ms
        || value.expires_at_ms - value.issued_at_ms > MAX_DECISION_TTL_MS
    {
        return Err(invalid(
            "business_denial",
            "invalid path, audit or validity",
        ));
    }
    #[derive(Serialize)]
    struct Payload<'a> {
        domain: &'static str,
        key_id: &'a str,
        path: &'a str,
        request_digest: &'a str,
        audit_id: &'a str,
        issued_at_ms: u64,
        expires_at_ms: u64,
    }
    encode(&Payload {
        domain: "astral-sdk-unified-business-denial-v1",
        key_id: &value.key_id,
        path: &value.path,
        request_digest: &value.request_digest,
        audit_id: &value.audit_id,
        issued_at_ms: value.issued_at_ms,
        expires_at_ms: value.expires_at_ms,
    })
}

impl SignedUnifiedSdkBusinessDenial {
    pub fn sign_until(
        key_id: impl Into<String>,
        key: &SigningKey,
        path: &str,
        request: &[u8],
        audit_id: &str,
        expires_at_ms: u64,
    ) -> Result<Self, ContractError> {
        if request.is_empty()
            || request.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
            || key.to_bytes() == [0; 32]
            || key.verifying_key().is_weak()
        {
            return Err(ContractError::InvalidSignature);
        }
        let mut result = Self {
            key_id: key_id.into(),
            path: path.into(),
            request_digest: digest_hex(request),
            audit_id: audit_id.into(),
            issued_at_ms: current_unix_millis()?,
            expires_at_ms,
            signature: String::new(),
        };
        result.signature =
            URL_SAFE_NO_PAD.encode(key.sign(&denial_signing_bytes(&result)?).to_bytes());
        Ok(result)
    }

    pub fn verify_current(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        path: &str,
        request: &[u8],
        audit_id: &str,
    ) -> Result<(), ContractError> {
        let started = Instant::now();
        let now = current_unix_millis()?;
        if key.is_weak()
            || self.key_id != expected_key_id
            || self.path != path
            || self.audit_id != audit_id
            || request.is_empty()
            || request.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
            || self.request_digest != digest_hex(request)
            || self.issued_at_ms > now.saturating_add(1_000)
            || now >= self.expires_at_ms
            || self.expires_at_ms > now.saturating_add(MAX_DECISION_TTL_MS + 1_000)
        {
            return Err(ContractError::InvalidSignature);
        }
        let remaining = self
            .expires_at_ms
            .checked_sub(now)
            .and_then(|v| v.checked_sub(1))
            .ok_or(ContractError::DecisionExpired)?;
        let deadline = started
            .checked_add(Duration::from_millis(remaining))
            .ok_or(ContractError::DecisionExpired)?;
        verify_signature(key, &denial_signing_bytes(self)?, &self.signature)?;
        if current_unix_millis()? >= self.expires_at_ms || Instant::now() >= deadline {
            return Err(ContractError::DecisionExpired);
        }
        Ok(())
    }
}

fn signing_bytes(value: &SignedUnifiedSdkBusinessObservation) -> Result<Vec<u8>, ContractError> {
    bounded_identifier(&value.key_id, "key_id", 64)?;
    validate_digest(&value.request_digest, "request_digest")?;
    if !matches!(
        value.path.as_str(),
        UNIFIED_SDK_WRITE_EXECUTION_PATH | UNIFIED_SDK_BUSINESS_RECOVERY_PATH
    ) || value.issued_at_ms == 0
        || value.expires_at_ms <= value.issued_at_ms
        || value.expires_at_ms - value.issued_at_ms > MAX_DECISION_TTL_MS
    {
        return Err(invalid("business_observation", "invalid path or validity"));
    }
    let lookup = UnifiedSdkBusinessRecoveryLookup {
        app_id: value.observation.app_id.clone(),
        operation_id: value.observation.operation_id.clone(),
    };
    value.observation.validate_for(&lookup)?;
    #[derive(Serialize)]
    struct Payload<'a> {
        domain: &'static str,
        key_id: &'a str,
        path: &'a str,
        request_digest: &'a str,
        observation: &'a UnifiedSdkBusinessRecoveryObservation,
        issued_at_ms: u64,
        expires_at_ms: u64,
    }
    encode(&Payload {
        domain: "astral-sdk-unified-business-observation-v1",
        key_id: &value.key_id,
        path: &value.path,
        request_digest: &value.request_digest,
        observation: &value.observation,
        issued_at_ms: value.issued_at_ms,
        expires_at_ms: value.expires_at_ms,
    })
}

impl SignedUnifiedSdkBusinessObservation {
    pub fn sign(
        key_id: impl Into<String>,
        key: &SigningKey,
        path: &str,
        request: &[u8],
        observation: UnifiedSdkBusinessRecoveryObservation,
    ) -> Result<Self, ContractError> {
        let now = current_unix_millis()?;
        let expiry = now
            .checked_add(MAX_DECISION_TTL_MS)
            .ok_or(ContractError::DecisionExpired)?;
        Self::sign_until(key_id, key, path, request, observation, expiry)
    }

    /// The caller may restrict expiry to an earlier policy/session deadline.
    pub fn sign_until(
        key_id: impl Into<String>,
        key: &SigningKey,
        path: &str,
        request: &[u8],
        observation: UnifiedSdkBusinessRecoveryObservation,
        expires_at_ms: u64,
    ) -> Result<Self, ContractError> {
        if request.is_empty()
            || request.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
            || key.to_bytes() == [0; 32]
            || key.verifying_key().is_weak()
        {
            return Err(ContractError::InvalidSignature);
        }
        let now = current_unix_millis()?;
        let mut result = Self {
            key_id: key_id.into(),
            path: path.into(),
            request_digest: digest_hex(request),
            observation,
            issued_at_ms: now,
            expires_at_ms,
            signature: String::new(),
        };
        result.signature = URL_SAFE_NO_PAD.encode(key.sign(&signing_bytes(&result)?).to_bytes());
        Ok(result)
    }

    /// Verify the fixed key, exact request and route with wall and monotonic
    /// deadlines. An observation is historical, even if this signature is fresh.
    pub fn verify_current(
        &self,
        key: &VerifyingKey,
        expected_key_id: &str,
        path: &str,
        request: &[u8],
        lookup: &UnifiedSdkBusinessRecoveryLookup,
    ) -> Result<UnifiedSdkBusinessRecoveryObservation, ContractError> {
        let started = Instant::now();
        let now = current_unix_millis()?;
        if key.is_weak()
            || self.key_id != expected_key_id
            || self.path != path
            || request.is_empty()
            || request.len() > MAX_UNIFIED_WRITE_TRANSPORT_BYTES
            || self.request_digest != digest_hex(request)
            || self.issued_at_ms > now.saturating_add(1_000)
            || now >= self.expires_at_ms
            || self.expires_at_ms > now.saturating_add(MAX_DECISION_TTL_MS + 1_000)
        {
            return Err(ContractError::InvalidSignature);
        }
        let remaining = self
            .expires_at_ms
            .checked_sub(now)
            .and_then(|v| v.checked_sub(1))
            .ok_or(ContractError::DecisionExpired)?;
        let deadline = started
            .checked_add(Duration::from_millis(remaining))
            .ok_or(ContractError::DecisionExpired)?;
        self.observation.validate_for(lookup)?;
        verify_signature(key, &signing_bytes(self)?, &self.signature)?;
        if current_unix_millis()? >= self.expires_at_ms || Instant::now() >= deadline {
            return Err(ContractError::DecisionExpired);
        }
        Ok(self.observation.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denial_binds_exact_request_path_and_audit() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let other = SigningKey::from_bytes(&[12; 32]);
        let audit = "00000000-0000-4000-8000-000000000001";
        let body = b"signed original request";
        let denial = SignedUnifiedSdkBusinessDenial::sign_until(
            "decision_key",
            &key,
            UNIFIED_SDK_READ_EXECUTION_PATH,
            body,
            audit,
            current_unix_millis().unwrap() + 4_000,
        )
        .unwrap();
        assert!(denial
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_READ_EXECUTION_PATH,
                body,
                audit
            )
            .is_ok());
        assert!(denial
            .verify_current(
                &other.verifying_key(),
                "decision_key",
                UNIFIED_SDK_READ_EXECUTION_PATH,
                body,
                audit
            )
            .is_err());
        assert!(denial
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                body,
                audit
            )
            .is_err());
        assert!(denial
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_READ_EXECUTION_PATH,
                b"other",
                audit
            )
            .is_err());
        assert!(denial
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_READ_EXECUTION_PATH,
                body,
                "00000000-0000-4000-8000-000000000002"
            )
            .is_err());
        let mut changed = denial;
        changed.audit_id = "00000000-0000-4000-8000-000000000002".into();
        assert!(changed
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_READ_EXECUTION_PATH,
                body,
                &changed.audit_id
            )
            .is_err());
    }

    #[test]
    fn observation_binds_route_request_key_and_original_operation() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let other = SigningKey::from_bytes(&[8; 32]);
        let lookup = UnifiedSdkBusinessRecoveryLookup {
            app_id: "app_a".into(),
            operation_id: "operation_a".into(),
        };
        let query = UnifiedSdkBusinessRecoveryRequest::new(
            lookup.clone(),
            &"1".repeat(64),
            &"2".repeat(64),
            [9; 16],
        )
        .unwrap();
        assert!(UnifiedSdkBusinessRecoveryRequest::new(
            lookup.clone(),
            "invalid",
            &"2".repeat(64),
            [9; 16]
        )
        .is_err());
        assert!(UnifiedSdkBusinessRecoveryRequest::new(
            lookup.clone(),
            &"1".repeat(64),
            "invalid",
            [9; 16]
        )
        .is_err());
        let body = serde_json::to_vec(&query).unwrap();
        let observation = UnifiedSdkBusinessRecoveryObservation {
            app_id: lookup.app_id.clone(),
            operation_id: lookup.operation_id.clone(),
            recorded_at: 100,
            observed_at: 101,
        };
        let signed = SignedUnifiedSdkBusinessObservation::sign(
            "decision_key",
            &key,
            UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
            &body,
            observation.clone(),
        )
        .unwrap();
        assert_eq!(
            signed
                .verify_current(
                    &key.verifying_key(),
                    "decision_key",
                    UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                    &body,
                    &lookup
                )
                .unwrap(),
            observation
        );
        assert!(signed
            .verify_current(
                &other.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &body,
                &lookup
            )
            .is_err());
        assert!(signed
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_WRITE_EXECUTION_PATH,
                &body,
                &lookup
            )
            .is_err());
        let other_query = UnifiedSdkBusinessRecoveryRequest::new(
            lookup.clone(),
            &"1".repeat(64),
            &"2".repeat(64),
            [10; 16],
        )
        .unwrap();
        assert!(signed
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &serde_json::to_vec(&other_query).unwrap(),
                &lookup
            )
            .is_err());
        let mut altered_query = query.clone();
        altered_query.operation_digest = "3".repeat(64);
        assert!(signed
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &serde_json::to_vec(&altered_query).unwrap(),
                &lookup,
            )
            .is_err());
        altered_query = query.clone();
        altered_query.original_request_digest = "4".repeat(64);
        assert!(signed
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &serde_json::to_vec(&altered_query).unwrap(),
                &lookup,
            )
            .is_err());
        let mut altered = signed.clone();
        altered.observation.recorded_at += 1;
        assert!(altered
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &body,
                &lookup
            )
            .is_err());
        let mut expired = signed;
        expired.expires_at_ms = current_unix_millis().unwrap();
        assert!(expired
            .verify_current(
                &key.verifying_key(),
                "decision_key",
                UNIFIED_SDK_BUSINESS_RECOVERY_PATH,
                &body,
                &lookup
            )
            .is_err());
        assert!(UnifiedSdkBusinessRecoveryRequest::new(
            lookup,
            &"1".repeat(64),
            &"2".repeat(64),
            [0; 16]
        )
        .is_err());
    }
}
