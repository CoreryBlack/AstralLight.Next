-- Additive credential-revocation operation and audit record.
-- Apply only after the base schema is reconciled, with all credential and
-- session writers fenced. DDL commits implicitly; an interrupted run is
-- UNKNOWN until the original run is reconciled. Never rerun or DROP objects
-- to force success.
--
-- Required session variables: @unified_expected_database,
-- @unified_expected_server_uuid, @unified_run_id, @unified_artifact_sha256,
-- @unified_base_artifact_sha256, @unified_approval_ref, @unified_backup_ref,
-- @unified_recovery_ref.

SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;

SELECT IF(@unified_run_id IS NOT NULL
    AND REGEXP_LIKE(@unified_run_id, '^[a-z0-9][a-z0-9_-]{7,63}$', 'c')
    AND @unified_artifact_sha256 IS NOT NULL
    AND REGEXP_LIKE(@unified_artifact_sha256, '^[0-9a-f]{64}$', 'c')
    AND @unified_base_artifact_sha256 IS NOT NULL
    AND REGEXP_LIKE(@unified_base_artifact_sha256, '^[0-9a-f]{64}$', 'c')
    AND @unified_approval_ref IS NOT NULL
    AND OCTET_LENGTH(@unified_approval_ref) BETWEEN 8 AND 512
    AND @unified_backup_ref IS NOT NULL
    AND OCTET_LENGTH(@unified_backup_ref) BETWEEN 8 AND 512
    AND @unified_recovery_ref IS NOT NULL
    AND OCTET_LENGTH(@unified_recovery_ref) BETWEEN 8 AND 512,
    1, JSON_EXTRACT('credential revocation evidence preflight failed', '$')) AS evidence_preflight;

CREATE TABLE unified_auth_credential_revocation_schema_run (
    run_id VARBINARY(64) NOT NULL,
    server_uuid VARBINARY(64) NOT NULL,
    database_name VARBINARY(64) NOT NULL,
    artifact_sha256 BINARY(32) NOT NULL,
    base_artifact_sha256 BINARY(32) NOT NULL,
    approval_ref VARBINARY(512) NOT NULL,
    backup_ref VARBINARY(512) NOT NULL,
    recovery_ref VARBINARY(512) NOT NULL,
    run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    started_at BIGINT NOT NULL,
    finished_at BIGINT NULL,
    PRIMARY KEY (run_id),
    CONSTRAINT ck_unified_credential_rev_schema_state CHECK (
        (run_state = 'STARTED' AND finished_at IS NULL)
        OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
    )
) ENGINE=InnoDB;

-- One immutable operation/audit record per credential revocation. The request
-- digest binds the operation, credential, acting session, refresh token and
-- token digest; it is correlation evidence, not authorization.
CREATE TABLE unified_auth_credential_revocation (
    operation_id BINARY(16) NOT NULL,
    kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    actor_session_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    new_generation BIGINT UNSIGNED NOT NULL,
    revoked_sessions INT UNSIGNED NOT NULL,
    revoked_families INT UNSIGNED NOT NULL,
    revoked_access_tokens INT UNSIGNED NOT NULL,
    revoked_refresh_tokens INT UNSIGNED NOT NULL,
    request_digest BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    KEY ix_unified_credential_revocation_credential (credential_id, committed_at),
    CONSTRAINT ck_unified_credential_rev_kind CHECK (kind = 'CREDENTIAL_REVOKE'),
    CONSTRAINT ck_unified_credential_rev_ids CHECK (
        operation_id <> 0x00000000000000000000000000000000
        AND user_id <> 0x00000000000000000000000000000000
        AND credential_id <> 0x00000000000000000000000000000000
        AND actor_session_id <> 0x00000000000000000000000000000000
        AND previous_refresh_token_id <> 0x00000000000000000000000000000000
    ),
    CONSTRAINT ck_unified_credential_rev_generation CHECK (
        previous_generation > 0
        AND new_generation = previous_generation + 1
        AND new_generation < 18446744073709551615
    ),
    CONSTRAINT ck_unified_credential_rev_counts CHECK (
        revoked_sessions BETWEEN 1 AND 1024
        AND revoked_families BETWEEN 1 AND 1024
        AND revoked_access_tokens <= 262144
        AND revoked_refresh_tokens <= 262144
    ),
    CONSTRAINT ck_unified_credential_rev_time CHECK (committed_at > 0),
    CONSTRAINT fk_unified_credential_rev_credential FOREIGN KEY (credential_id, user_id)
        REFERENCES unified_auth_credential (credential_id, user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

INSERT INTO unified_auth_credential_revocation_schema_run
    (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
     approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
VALUES
    (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
     UNHEX(@unified_base_artifact_sha256), @unified_approval_ref, @unified_backup_ref,
     @unified_recovery_ref, 'APPLIED', UNIX_TIMESTAMP(), UNIX_TIMESTAMP());
