-- UNVALIDATED DRAFT: do not adopt or run in a real environment before the
-- MySQL integration, concurrency, failure/recovery and schema postcondition
-- tests in Docs/迁移/主线统一授权迁移方案_V0.1.md have passed.
-- This artifact is deliberately outside astral-db/migrations and is never
-- loaded by the existing V6 startup or sqlx migrator.
--
-- Execute only in a dedicated mysql client session after independent human
-- approval, target/backup/recovery preflight, artifact checksum verification,
-- stopping the old writers and reconciling all unknown results. Do not use
-- mysql --force. All variables below are operator-supplied and non-secret:
-- @unified_expected_database, @unified_expected_server_uuid, @unified_run_id,
-- @unified_artifact_sha256, @unified_approval_ref, @unified_backup_ref,
-- @unified_recovery_ref. The supplied digest is recorded, not self-verified.
-- This script creates no users, cards, grants, confirmations or publication
-- bootstrap. DDL completion is neither schema acceptance nor authorization.
-- MySQL DDL implicitly commits. A partial or UNKNOWN run must be reconciled;
-- the namespace preflight refuses replay. See the recovery plan; never DROP
-- tables or rerun simply to make the job green.

-- Check the target before creating even the migration routine. The routine
-- repeats the authoritative check and checks namespace/ownership itself.
-- An error here must terminate the dedicated client session (no --force).
SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;
DELIMITER $$
CREATE PROCEDURE unified_auth_migrate_20261207000001()
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock_name VARCHAR(64);
    DECLARE v_lock_status INT DEFAULT 0;
    DECLARE v_existing BIGINT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        IF v_lock_status = 1 THEN
            DO RELEASE_LOCK(v_lock_name);
        END IF;
        RESIGNAL;
    END;

    IF DATABASE() IS NULL OR @unified_expected_database IS NULL
        OR CAST(DATABASE() AS BINARY) <> CAST(@unified_expected_database AS BINARY)
        OR @unified_expected_server_uuid IS NULL
        OR CAST(@@server_uuid AS BINARY) <> CAST(@unified_expected_server_uuid AS BINARY) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration server preflight failed';
    END IF;
    IF @unified_run_id IS NULL
        OR NOT REGEXP_LIKE(@unified_run_id, '^[a-z0-9][a-z0-9_-]{7,63}$', 'c')
        OR @unified_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration evidence preflight failed';
    END IF;

    SET v_lock_name = CONCAT('astral-unified-', LEFT(SHA2(DATABASE(), 256), 32));
    SET v_lock_status = GET_LOCK(v_lock_name, 0);
    IF v_lock_status IS NULL OR v_lock_status <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration lock unavailable';
    END IF;
    SELECT COUNT(*) INTO v_existing FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND LEFT(LOWER(TABLE_NAME), 13) = 'unified_auth_';
    IF v_existing <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified namespace exists; reconcile before retry';
    END IF;
    SELECT COUNT(*) INTO v_existing FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND LEFT(LOWER(CONSTRAINT_NAME), 11) IN ('ck_unified_', 'fk_unified_');
    IF v_existing <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified constraint namespace exists';
    END IF;

    -- The durable marker is not an adoption record. APPLIED says only that
    -- the SQL reached its end; STARTED or absent after a connection failure
    -- is UNKNOWN until the schema and database history are reconciled.
    CREATE TABLE unified_auth_schema_run (
        run_id VARBINARY(64) NOT NULL,
        server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL,
        artifact_sha256 BINARY(32) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL,
        backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL,
        run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        started_at BIGINT NOT NULL,
        finished_at BIGINT NULL,
        PRIMARY KEY (run_id),
        CONSTRAINT ck_unified_schema_run_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_schema_run
        (run_id, server_uuid, database_name, artifact_sha256, approval_ref,
         backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        @unified_approval_ref, @unified_backup_ref, @unified_recovery_ref,
        'STARTED', UNIX_TIMESTAMP(), NULL);

-- Unified authorization source facts. This schema only creates source
-- structures; it does not create initial users, cards, confirmations, grants,
-- registry entries or publication proof. The CURRENT V6 reader cannot consume
-- these tables. A future reader must prove complete, fresh, published evidence
-- and must not treat a source row or an outbox acknowledgement as an ALLOW.
--
-- IDs use UUID network byte order. Tenant acyclicity, authorized mutations,
-- self-confirmation prevention, current-version closure, hash verification and
-- the complete durable publication protocol remain application obligations.

CREATE TABLE unified_auth_user (
    user_id BINARY(16) NOT NULL,
    user_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    CONSTRAINT ck_unified_user_state CHECK (user_state IN ('ACTIVE', 'DISABLED')),
    PRIMARY KEY (user_id)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_identity_card (
    identity_card_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    identity_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    valid_from BIGINT NULL,
    valid_until BIGINT NULL,
    PRIMARY KEY (identity_card_id),
    UNIQUE KEY uq_unified_identity_card_user (user_id),
    UNIQUE KEY uq_unified_identity_card_owner (identity_card_id, user_id),
    CONSTRAINT ck_unified_identity_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_identity_state CHECK (identity_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    CONSTRAINT ck_unified_identity_window CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until),
    CONSTRAINT fk_unified_identity_card_user FOREIGN KEY (user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Identity owns credential lifecycle. Password verifiers are never grants;
-- every session binds the exact active credential generation.
CREATE TABLE unified_auth_credential (
    credential_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    login_name VARBINARY(255) NOT NULL,
    password_hash VARBINARY(1024) NOT NULL,
    credential_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    mfa_required BOOLEAN NOT NULL,
    PRIMARY KEY (credential_id),
    UNIQUE KEY uq_unified_credential_owner (credential_id, user_id),
    UNIQUE KEY uq_unified_credential_login (login_name),
    CONSTRAINT ck_unified_credential_name CHECK (OCTET_LENGTH(login_name) > 0),
    CONSTRAINT ck_unified_credential_hash CHECK (OCTET_LENGTH(password_hash) > 0),
    CONSTRAINT ck_unified_credential_state CHECK (credential_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    CONSTRAINT ck_unified_credential_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_credential_mfa CHECK (mfa_required IN (0, 1)),
    CONSTRAINT fk_unified_credential_user FOREIGN KEY (user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_tenant (
    tenant_id BINARY(16) NOT NULL,
    parent_tenant_id BINARY(16) NULL,
    tenant_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (tenant_id),
    KEY ix_unified_tenant_parent (parent_tenant_id),
    CONSTRAINT ck_unified_tenant_not_self_parent
        CHECK (parent_tenant_id IS NULL OR parent_tenant_id <> tenant_id),
    CONSTRAINT ck_unified_tenant_state CHECK (tenant_state IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT fk_unified_tenant_parent FOREIGN KEY (parent_tenant_id)
        REFERENCES unified_auth_tenant (tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_user_card (
    user_card_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    card_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    binding_set_generation BIGINT UNSIGNED NOT NULL,
    valid_from BIGINT NULL,
    valid_until BIGINT NULL,
    PRIMARY KEY (user_card_id),
    UNIQUE KEY uq_unified_user_card_owner (user_card_id, user_id, tenant_id),
    KEY ix_unified_user_card_user (user_id),
    KEY ix_unified_user_card_tenant (tenant_id),
    CONSTRAINT ck_unified_user_card_state CHECK (card_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    CONSTRAINT ck_unified_card_binding_generation CHECK (binding_set_generation > 0 AND binding_set_generation < 18446744073709551615),
    CONSTRAINT ck_unified_user_card_window
        CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until),
    CONSTRAINT fk_unified_user_card_user FOREIGN KEY (user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_user_card_tenant FOREIGN KEY (tenant_id)
        REFERENCES unified_auth_tenant (tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Session and credential facts are separate owners, not authorization grants.
-- Runtime adoption additionally requires complete writer/owner coverage,
-- safe authority topology, invalidation delivery and verified recovery.
CREATE TABLE unified_auth_session_family (
    family_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    family_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (family_id),
    UNIQUE KEY uq_unified_family_owner (family_id, user_id),
    CONSTRAINT ck_unified_family_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_family_state CHECK (family_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_family_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_family_user FOREIGN KEY (user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session (
    session_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    session_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (session_id),
    UNIQUE KEY uq_unified_session_family (session_id, family_id),
    CONSTRAINT ck_unified_session_version CHECK (session_version > 0 AND session_version < 18446744073709551615),
    CONSTRAINT ck_unified_session_credential_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
    CONSTRAINT ck_unified_session_epoch CHECK (session_epoch > 0 AND session_epoch < 18446744073709551615),
    CONSTRAINT ck_unified_session_state CHECK (session_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_session_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_session_identity FOREIGN KEY (identity_card_id, user_id)
        REFERENCES unified_auth_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_user_card FOREIGN KEY (user_card_id, user_id, tenant_id)
        REFERENCES unified_auth_user_card (user_card_id, user_id, tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_family FOREIGN KEY (family_id, user_id)
        REFERENCES unified_auth_session_family (family_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_credential FOREIGN KEY (credential_id, user_id)
        REFERENCES unified_auth_credential (credential_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_access_token (
    token_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    token_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_unified_access_digest (token_digest),
    KEY ix_unified_access_token_session (session_id, family_id),
    CONSTRAINT ck_unified_access_token_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_access_token_state CHECK (token_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_access_token_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_access_token_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Only a credential digest is stored. Switching cards retains the family but
-- rotates its session's refresh credential together with session fences and
-- new access-token registration; no old refresh may be accepted afterward.
CREATE TABLE unified_auth_refresh_token (
    token_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    token_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    active_session_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN token_state = 'ACTIVE' THEN session_id ELSE NULL END) STORED,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_unified_refresh_active_session (active_session_id),
    UNIQUE KEY uq_unified_refresh_digest (token_digest),
    KEY ix_unified_refresh_session (session_id, family_id),
    CONSTRAINT ck_unified_refresh_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_refresh_state CHECK (token_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_refresh_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_refresh_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- One stable login operation. Token bytes are not stored; the exact signed
-- credentials can be reconstructed from these facts and checked by digest.
CREATE TABLE unified_auth_session_issue (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    access_token_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    issued_at BIGINT NOT NULL,
    access_expires_at BIGINT NOT NULL,
    refresh_expires_at BIGINT NOT NULL,
    access_digest BINARY(32) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_issue_session (session_id),
    UNIQUE KEY uq_unified_issue_access (access_token_id),
    UNIQUE KEY uq_unified_issue_refresh (refresh_token_id),
    CONSTRAINT ck_unified_issue_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
    CONSTRAINT ck_unified_issue_time CHECK (issued_at > 0 AND access_expires_at > issued_at AND refresh_expires_at > issued_at),
    CONSTRAINT fk_unified_issue_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Immutable correlation for a logout committed with the revoked session.
-- The refresh credential itself is never stored; its digest binds a retry.
CREATE TABLE unified_auth_session_logout (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    revoked_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_logout_session (session_id),
    CONSTRAINT ck_unified_logout_time CHECK (revoked_at > 0),
    CONSTRAINT fk_unified_logout_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- One exact refresh rotation per operation and previous refresh credential.
-- Token bytes are reconstructed only after this record and live session match.
CREATE TABLE unified_auth_session_refresh (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    previous_refresh_digest BINARY(32) NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    access_token_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    refresh_generation BIGINT UNSIGNED NOT NULL,
    issued_at BIGINT NOT NULL,
    access_expires_at BIGINT NOT NULL,
    refresh_expires_at BIGINT NOT NULL,
    access_digest BINARY(32) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_refresh_previous (previous_refresh_token_id),
    UNIQUE KEY uq_unified_refresh_version (session_id, session_version),
    UNIQUE KEY uq_unified_refresh_access (access_token_id),
    UNIQUE KEY uq_unified_refresh_new (refresh_token_id),
    CONSTRAINT ck_unified_refresh_generations CHECK (
        credential_generation > 0 AND credential_generation < 18446744073709551615
        AND session_version > 1 AND session_version < 18446744073709551615
        AND session_epoch > 1 AND session_epoch < 18446744073709551615
        AND refresh_generation > 1 AND refresh_generation < 18446744073709551615
    ),
    CONSTRAINT ck_unified_refresh_time CHECK (issued_at > 0 AND access_expires_at > issued_at AND refresh_expires_at > issued_at),
    CONSTRAINT fk_unified_refresh_rotation_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- One immutable audit/operation record per committed session operation that
-- publishes a fence: card switch, refresh or logout. The exact intent digest
-- binds the old and new session, target and token bytes; it is correlation
-- evidence, not authorization or current-token proof. Logout has no new tokens
-- and advances the version/epoch while revoking the family.
CREATE TABLE unified_auth_session_rotation (
    operation_id BINARY(16) NOT NULL,
    rotation_kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    previous_user_card_id BINARY(16) NOT NULL,
    previous_tenant_id BINARY(16) NOT NULL,
    target_user_card_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    new_access_token_id BINARY(16) NULL,
    new_refresh_token_id BINARY(16) NULL,
    previous_session_version BIGINT UNSIGNED NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    previous_session_epoch BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    switch_digest BINARY(32) NOT NULL,
    intent_digest BINARY(32) NOT NULL,
    wire_sha256 BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_rotation_session_version (session_id, session_version),
    CONSTRAINT ck_unified_rotation_kind CHECK (rotation_kind IN ('SWITCH', 'REFRESH', 'LOGOUT')),
    CONSTRAINT ck_unified_rotation_tokens CHECK (
        (rotation_kind IN ('SWITCH', 'REFRESH')
            AND new_access_token_id IS NOT NULL AND new_refresh_token_id IS NOT NULL)
        OR (rotation_kind = 'LOGOUT'
            AND new_access_token_id IS NULL AND new_refresh_token_id IS NULL)
    ),
    CONSTRAINT ck_unified_rotation_versions CHECK (
        previous_session_version > 0 AND session_version = previous_session_version + 1
        AND previous_session_epoch > 0 AND session_epoch = previous_session_epoch + 1
        AND session_version < 18446744073709551615 AND session_epoch < 18446744073709551615
    ),
    CONSTRAINT ck_unified_rotation_time CHECK (committed_at > 0),
    CONSTRAINT fk_unified_rotation_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- A stable notification intent commits with the rotation. This state is
-- transport bookkeeping only and neither delivery nor an ACK grants access.
CREATE TABLE unified_auth_session_rotation_outbox (
    message_id BINARY(16) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    wire_envelope VARBINARY(4096) NOT NULL,
    wire_sha256 BINARY(32) NOT NULL,
    delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_until BIGINT NULL,
    attempt_count INT UNSIGNED NOT NULL,
    available_at BIGINT NOT NULL,
    PRIMARY KEY (message_id),
    UNIQUE KEY uq_unified_rotation_outbox_operation (operation_id),
    KEY ix_unified_rotation_outbox_pending (delivery_state, available_at, message_id),
    CONSTRAINT ck_unified_rotation_outbox_state
        CHECK (delivery_state IN ('PENDING', 'LEASED', 'SENDING', 'DELIVERED', 'IN_DOUBT', 'QUARANTINED')),
    CONSTRAINT ck_unified_rotation_outbox_wire CHECK (OCTET_LENGTH(wire_envelope) > 0),
    CONSTRAINT ck_unified_rotation_outbox_lease CHECK (
        (delivery_state IN ('LEASED', 'SENDING') AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (delivery_state NOT IN ('LEASED', 'SENDING') AND lease_owner IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT ck_unified_rotation_outbox_claim CHECK (
        (lease_generation = 0 AND attempt_count = 0 AND lease_token IS NULL)
        OR (lease_generation > 0 AND lease_generation = attempt_count AND lease_token IS NOT NULL)
    ),
    CONSTRAINT fk_unified_rotation_outbox_operation FOREIGN KEY (operation_id)
        REFERENCES unified_auth_session_rotation (operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- A node-local durable receipt for an exact committed source message. APPLIED
-- records an idempotent local eviction only; it is not an authorization or
-- a proof that every other node has received the event.
CREATE TABLE unified_auth_session_fence_inbox (
    node_region VARBINARY(64) NOT NULL,
    node_id VARBINARY(128) NOT NULL,
    message_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    wire_sha256 BINARY(32) NOT NULL,
    receipt_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_until BIGINT NULL,
    attempt_count INT UNSIGNED NOT NULL,
    received_at BIGINT NOT NULL,
    applied_at BIGINT NULL,
    PRIMARY KEY (node_region,node_id,message_id),
    KEY ix_unified_fence_inbox_recovery (node_region,node_id,receipt_state,lease_until),
    CONSTRAINT ck_unified_fence_inbox_state
        CHECK (receipt_state IN ('PENDING','PROCESSING','APPLIED','QUARANTINED')),
    CONSTRAINT ck_unified_fence_inbox_lease CHECK (
        (receipt_state = 'PROCESSING' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (receipt_state <> 'PROCESSING' AND lease_owner IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_generation CHECK (
        (lease_generation = 0 AND attempt_count = 0 AND lease_token IS NULL)
        OR (lease_generation > 0 AND lease_generation = attempt_count AND lease_token IS NOT NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_applied CHECK (
        (receipt_state = 'APPLIED' AND applied_at IS NOT NULL)
        OR (receipt_state <> 'APPLIED' AND applied_at IS NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_time CHECK (received_at > 0),
    CONSTRAINT fk_unified_fence_inbox_message FOREIGN KEY (message_id)
        REFERENCES unified_auth_session_rotation_outbox (message_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_rule_set (
    rule_set_id BINARY(16) NOT NULL,
    owner_tenant_id BINARY(16) NOT NULL,
    current_version VARBINARY(255) NOT NULL,
    rule_set_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (rule_set_id),
    KEY ix_unified_rule_set_owner (owner_tenant_id),
    CONSTRAINT ck_unified_rule_set_current_version CHECK (OCTET_LENGTH(current_version) > 0),
    CONSTRAINT ck_unified_rule_set_state CHECK (rule_set_state IN ('ACTIVE', 'RETIRED')),
    CONSTRAINT ck_unified_ruleset_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT fk_unified_rule_set_owner FOREIGN KEY (owner_tenant_id)
        REFERENCES unified_auth_tenant (tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_rule_set_version (
    rule_set_id BINARY(16) NOT NULL,
    version_bytes VARBINARY(255) NOT NULL,
    content_bytes LONGBLOB NOT NULL,
    timestamp_bytes VARBINARY(255) NOT NULL,
    hash_input_bytes LONGBLOB NOT NULL,
    hash_bytes VARBINARY(32) NOT NULL,
    PRIMARY KEY (rule_set_id, version_bytes),
    CONSTRAINT ck_unified_rule_version_nonempty CHECK (OCTET_LENGTH(version_bytes) > 0),
    CONSTRAINT ck_unified_rule_content_size
        CHECK (OCTET_LENGTH(content_bytes) > 0 AND OCTET_LENGTH(content_bytes) <= 16777216),
    CONSTRAINT ck_unified_rule_timestamp_nonempty CHECK (OCTET_LENGTH(timestamp_bytes) > 0),
    CONSTRAINT ck_unified_rule_hash_input_nonempty CHECK (OCTET_LENGTH(hash_input_bytes) > 0),
    CONSTRAINT ck_unified_rule_hash_length CHECK (OCTET_LENGTH(hash_bytes) = 32),
    CONSTRAINT fk_unified_rule_version_set FOREIGN KEY (rule_set_id)
        REFERENCES unified_auth_rule_set (rule_set_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_card_rule_set_binding (
    binding_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    binding_layer VARCHAR(7) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    valid_from BIGINT NULL,
    valid_until BIGINT NULL,
    owner_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    tenant_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    removed_at BIGINT NULL,
    removed_by BINARY(16) NULL,
    active_user_card_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN removed_at IS NULL THEN user_card_id ELSE NULL END) STORED,
    active_rule_set_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN removed_at IS NULL THEN rule_set_id ELSE NULL END) STORED,
    overlay_guard BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN removed_at IS NULL AND binding_layer = 'OVERLAY' THEN user_card_id ELSE NULL END) STORED,
    PRIMARY KEY (binding_id),
    UNIQUE KEY uq_unified_card_ruleset_active (active_user_card_id, active_rule_set_id),
    UNIQUE KEY uq_unified_card_overlay_active (overlay_guard),
    UNIQUE KEY uq_unified_binding_set (binding_id, rule_set_id),
    KEY ix_unified_binding_card (user_card_id, removed_at, removed_by, binding_id),
    KEY ix_unified_binding_ruleset (rule_set_id),
    CONSTRAINT ck_unified_binding_layer CHECK (binding_layer IN ('BASE', 'OVERLAY')),
    CONSTRAINT ck_unified_binding_window
        CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until),
    CONSTRAINT ck_unified_binding_owner_scope CHECK (owner_scope IN ('self', 'all')),
    CONSTRAINT ck_unified_binding_tenant_scope CHECK (tenant_scope IN ('self', 'self+descendants')),
    CONSTRAINT ck_unified_binding_removal
        CHECK ((removed_at IS NULL AND removed_by IS NULL) OR
               (removed_at IS NOT NULL AND removed_at > 0 AND removed_by IS NOT NULL
                AND removed_by <> X'00000000000000000000000000000000')),
    CONSTRAINT fk_unified_binding_card FOREIGN KEY (user_card_id)
        REFERENCES unified_auth_user_card (user_card_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_binding_set FOREIGN KEY (rule_set_id)
        REFERENCES unified_auth_rule_set (rule_set_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_binding_removed_by FOREIGN KEY (removed_by)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_binding_confirmation (
    confirmation_id BINARY(16) NOT NULL,
    binding_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    observed_version VARBINARY(255) NOT NULL,
    confirmer_user_id BINARY(16) NOT NULL,
    scope_bytes LONGBLOB NOT NULL,
    operation_id VARBINARY(255) NOT NULL,
    confirmed_at_bytes VARBINARY(255) NOT NULL,
    revoked_at BIGINT NULL,
    revoked_by BINARY(16) NULL,
    active_binding_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN revoked_at IS NULL THEN binding_id ELSE NULL END) STORED,
    PRIMARY KEY (confirmation_id),
    UNIQUE KEY uq_unified_binding_confirmation_active (active_binding_id),
    KEY ix_unified_binding_confirmation_binding (binding_id, rule_set_id),
    KEY ix_unified_binding_confirmation_version (rule_set_id, observed_version),
    KEY ix_unified_binding_confirmation_operation (operation_id),
    CONSTRAINT ck_unified_binding_confirmation_scope CHECK (OCTET_LENGTH(scope_bytes) > 0),
    CONSTRAINT ck_unified_binding_confirmation_operation CHECK (OCTET_LENGTH(operation_id) > 0),
    CONSTRAINT ck_unified_binding_confirmation_time CHECK (OCTET_LENGTH(confirmed_at_bytes) > 0),
    CONSTRAINT ck_unified_binding_confirmation_revocation
        CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR
               (revoked_at IS NOT NULL AND revoked_at > 0 AND revoked_by IS NOT NULL
                AND revoked_by <> X'00000000000000000000000000000000')),
    CONSTRAINT fk_unified_binding_confirmation_binding FOREIGN KEY (binding_id, rule_set_id)
        REFERENCES unified_auth_card_rule_set_binding (binding_id, rule_set_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_binding_confirmation_version FOREIGN KEY (rule_set_id, observed_version)
        REFERENCES unified_auth_rule_set_version (rule_set_id, version_bytes) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_binding_confirmation_confirmer FOREIGN KEY (confirmer_user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_binding_confirmation_revoker FOREIGN KEY (revoked_by)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_rule_set_change_confirmation (
    confirmation_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    version_bytes VARBINARY(255) NOT NULL,
    confirmer_user_id BINARY(16) NOT NULL,
    affected_scope_bytes LONGBLOB NOT NULL,
    operation_id VARBINARY(255) NOT NULL,
    confirmed_at_bytes VARBINARY(255) NOT NULL,
    revoked_at BIGINT NULL,
    revoked_by BINARY(16) NULL,
    PRIMARY KEY (confirmation_id),
    KEY ix_unified_change_confirmation_version (rule_set_id, version_bytes),
    KEY ix_unified_change_confirmation_operation (operation_id),
    CONSTRAINT ck_unified_change_confirmation_scope CHECK (OCTET_LENGTH(affected_scope_bytes) > 0),
    CONSTRAINT ck_unified_change_confirmation_operation CHECK (OCTET_LENGTH(operation_id) > 0),
    CONSTRAINT ck_unified_change_confirmation_time CHECK (OCTET_LENGTH(confirmed_at_bytes) > 0),
    CONSTRAINT ck_unified_change_confirmation_revocation
        CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR
               (revoked_at IS NOT NULL AND revoked_at > 0 AND revoked_by IS NOT NULL
                AND revoked_by <> X'00000000000000000000000000000000')),
    CONSTRAINT fk_unified_change_confirmation_version FOREIGN KEY (rule_set_id, version_bytes)
        REFERENCES unified_auth_rule_set_version (rule_set_id, version_bytes) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_change_confirmation_confirmer FOREIGN KEY (confirmer_user_id)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_change_confirmation_revoker FOREIGN KEY (revoked_by)
        REFERENCES unified_auth_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Registry tables are separate from the nine domain objects. The singleton head
-- is created by governed bootstrap, not by this migration, and must advance in
-- the same transaction as every accepted registry change.
-- Card binding/confirmation changes must advance binding_set_generation in the
-- same transaction; card ownership, tenant, status and validity changes also
-- advance it. Identity-card relationship/lifecycle changes must advance its
-- generation. Rule-set version, state or change-confirmation mutations must
-- similarly advance its generation.
-- Tenant-tree changes advance the separate tree head. These source generations
-- are candidate facts only and do not establish durable publication.
CREATE TABLE unified_auth_tenant_tree_head (
    singleton_id TINYINT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (singleton_id),
    CONSTRAINT ck_unified_tenant_tree_singleton CHECK (singleton_id = 1),
    CONSTRAINT ck_unified_tenant_tree_generation CHECK (generation > 0 AND generation < 18446744073709551615)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_registry_head (
    singleton_id TINYINT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (singleton_id),
    CONSTRAINT ck_unified_registry_singleton CHECK (singleton_id = 1),
    CONSTRAINT ck_unified_registry_generation CHECK (generation > 0 AND generation < 18446744073709551615)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_resource (
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    registration_state VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (resource_type),
    CONSTRAINT ck_unified_resource_state
        CHECK (registration_state IN ('ACTIVE', 'RETIRE_REQUESTED', 'RETIRED'))
) ENGINE=InnoDB;

CREATE TABLE unified_auth_resource_action (
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (resource_type, action_code),
    CONSTRAINT fk_unified_action_resource FOREIGN KEY (resource_type)
        REFERENCES unified_auth_resource (resource_type) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- A governance operation, its audit association and its event must be inserted
-- with the source rows and generation CAS in the SAME transaction. A matching
-- operation ID with another digest/message ID is a conflict, not a replay.
-- COMMIT UNKNOWN is reconciled by that identity before any retry. These tables
-- and rows do not by themselves prove admission, publication, or completeness.
CREATE TABLE unified_auth_governance_batch (
    batch_id BINARY(16) NOT NULL,
    actor_user_id BINARY(16) NOT NULL,
    actor_identity_card_id BINARY(16) NOT NULL,
    actor_user_card_id BINARY(16) NOT NULL,
    actor_tenant_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    operation_count SMALLINT UNSIGNED NOT NULL,
    batch_digest BINARY(32) NOT NULL,
    admission_digest BINARY(32) NOT NULL,
    scope_digest BINARY(32) NOT NULL,
    admission_scope_id BINARY(16) NULL,
    admission_database_fingerprint BINARY(32) NULL,
    admission_observed_at BIGINT NULL,
    admission_issued_at BIGINT NULL,
    admission_valid_until BIGINT NULL,
    admission_signature BINARY(64) NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (batch_id),
    UNIQUE KEY uq_unified_batch_authority (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id),
    CONSTRAINT ck_unified_batch_size CHECK (operation_count BETWEEN 1 AND 64),
    CONSTRAINT ck_unified_batch_time CHECK (committed_at > 0),
    CONSTRAINT ck_unified_batch_signed_admission CHECK (
        (admission_scope_id IS NULL AND admission_database_fingerprint IS NULL
            AND admission_observed_at IS NULL AND admission_issued_at IS NULL
            AND admission_valid_until IS NULL AND admission_signature IS NULL)
        OR
        (admission_scope_id IS NOT NULL AND admission_database_fingerprint IS NOT NULL
            AND admission_observed_at IS NOT NULL AND admission_issued_at IS NOT NULL
            AND admission_valid_until IS NOT NULL AND admission_signature IS NOT NULL
            AND admission_scope_id <> X'00000000000000000000000000000000'
            AND admission_observed_at > 0 AND admission_issued_at >= admission_observed_at
            AND committed_at >= admission_issued_at AND committed_at < admission_valid_until)
    )
) ENGINE=InnoDB;

CREATE TABLE unified_auth_operation (
    operation_id BINARY(16) NOT NULL,
    message_id BINARY(16) NOT NULL,
    batch_id BINARY(16) NOT NULL,
    batch_ordinal SMALLINT UNSIGNED NOT NULL,
    actor_user_id BINARY(16) NOT NULL,
    actor_identity_card_id BINARY(16) NOT NULL,
    actor_user_card_id BINARY(16) NOT NULL,
    actor_tenant_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    event_schema_version SMALLINT UNSIGNED NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    next_generation BIGINT UNSIGNED NOT NULL,
    change_digest BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_operation_message (message_id),
    UNIQUE KEY uq_unified_operation_pair (operation_id, message_id),
    UNIQUE KEY uq_unified_operation_scope_head (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, next_generation),
    UNIQUE KEY uq_unified_operation_batch_ordinal (batch_id, batch_ordinal),
    UNIQUE KEY uq_unified_operation_scope_generation (target_tenant_id, event_kind, aggregate_id, next_generation),
    UNIQUE KEY uq_unified_operation_exact_event (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, previous_generation, next_generation, change_digest),
    CONSTRAINT ck_unified_operation_edition CHECK (event_schema_version = 1),
    CONSTRAINT ck_unified_operation_ordinal CHECK (batch_ordinal < 64),
    CONSTRAINT ck_unified_operation_kind
        CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_operation_generations
        CHECK (previous_generation > 0 AND next_generation < 18446744073709551615
            AND next_generation = previous_generation + 1),
    CONSTRAINT fk_unified_operation_batch FOREIGN KEY (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id)
        REFERENCES unified_auth_governance_batch (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_governance_audit (
    operation_id BINARY(16) NOT NULL,
    admission_digest BINARY(32) NOT NULL,
    scope_digest BINARY(32) NOT NULL,
    change_bytes MEDIUMBLOB NOT NULL,
    confirmation_id BINARY(16) NULL,
    PRIMARY KEY (operation_id),
    CONSTRAINT ck_unified_governance_audit_change_size CHECK (OCTET_LENGTH(change_bytes) BETWEEN 1 AND 131072),
    CONSTRAINT fk_unified_governance_audit_operation FOREIGN KEY (operation_id)
        REFERENCES unified_auth_operation (operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- A durable audit row alone does not establish that the decision, identity,
-- publication coverage or time was valid; those have separate authority gates.
CREATE TABLE unified_auth_deny_audit (
    audit_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    decided_at BIGINT NOT NULL,
    payload VARBINARY(1024) NOT NULL,
    payload_digest BINARY(32) NOT NULL,
    PRIMARY KEY (audit_id),
    KEY ix_unified_deny_audit_tenant_time (tenant_id, decided_at, audit_id),
    CONSTRAINT ck_unified_deny_audit_time CHECK (decided_at > 0),
    CONSTRAINT ck_unified_deny_audit_payload CHECK (OCTET_LENGTH(payload) BETWEEN 1 AND 1024)
) ENGINE=InnoDB;

-- Event state is transport bookkeeping; DELIVERED/ACK is not publication.
-- Claiming and finalization must use a lease token and generation fence;
-- unknown results require reconciliation before retry or ownership transfer.
CREATE TABLE unified_auth_mutation_outbox (
    message_id BINARY(16) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_until BIGINT NULL,
    attempt_count INT UNSIGNED NOT NULL,
    available_at BIGINT NOT NULL,
    PRIMARY KEY (message_id),
    UNIQUE KEY uq_unified_outbox_operation (operation_id),
    KEY ix_unified_outbox_pending (delivery_state, available_at, message_id),
    CONSTRAINT ck_unified_outbox_state
        CHECK (delivery_state IN ('PENDING', 'LEASED', 'DELIVERED', 'QUARANTINED')),
    CONSTRAINT ck_unified_outbox_lease CHECK (
        (delivery_state = 'LEASED' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (delivery_state <> 'LEASED' AND lease_owner IS NULL AND lease_token IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT fk_unified_outbox_operation FOREIGN KEY (operation_id, message_id)
        REFERENCES unified_auth_operation (operation_id, message_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Bootstrap is an explicitly authorized and audited initialization, never an
-- implicit super-admin or a row created by the migration. Its approval and
-- provenance must be verified by the bootstrap job and adoption preflight.
CREATE TABLE unified_auth_publication_bootstrap (
    bootstrap_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    initial_source_generation BIGINT UNSIGNED NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    approval_digest BINARY(32) NOT NULL,
    evidence_reference VARBINARY(255) NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (bootstrap_id),
    UNIQUE KEY uq_unified_bootstrap_scope (tenant_id, event_kind, aggregate_id),
    UNIQUE KEY uq_unified_bootstrap_exact (bootstrap_id, tenant_id, event_kind, aggregate_id, initial_source_generation, artifact_hash),
    CONSTRAINT ck_unified_bootstrap_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_bootstrap_generation CHECK (initial_source_generation = 1),
    CONSTRAINT ck_unified_bootstrap_evidence CHECK (OCTET_LENGTH(evidence_reference) > 0),
    CONSTRAINT ck_unified_bootstrap_time CHECK (created_at > 0)
) ENGINE=InnoDB;

-- Immutable publication records; a head is installed only in the same commit
-- as the complete event receipts. A stored hash or status alone is not proof.
CREATE TABLE unified_auth_publication_record (
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    publication_revision BIGINT UNSIGNED NOT NULL,
    previous_source_generation BIGINT UNSIGNED NOT NULL,
    source_generation BIGINT UNSIGNED NOT NULL,
    event_count SMALLINT UNSIGNED NOT NULL,
    previous_commitment_hash BINARY(32) NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    events_hash BINARY(32) NOT NULL,
    commitment_hash BINARY(32) NOT NULL,
    bootstrap_id BINARY(16) NULL,
    last_operation_id BINARY(16) NULL,
    last_message_id BINARY(16) NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, event_kind, aggregate_id, publication_revision),
    UNIQUE KEY uq_unified_publication_source (tenant_id, event_kind, aggregate_id, source_generation),
    UNIQUE KEY uq_unified_publication_exact (tenant_id, event_kind, aggregate_id, publication_revision, source_generation, artifact_hash, commitment_hash),
    CONSTRAINT ck_unified_publication_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_publication_revision CHECK (publication_revision > 0 AND publication_revision < 18446744073709551615),
    CONSTRAINT ck_unified_publication_source CHECK (source_generation > 0 AND source_generation < 18446744073709551615),
    CONSTRAINT ck_unified_publication_time CHECK (committed_at > 0),
    CONSTRAINT ck_unified_publication_shape CHECK (
        (publication_revision = 1 AND previous_source_generation = 0 AND source_generation = 1
         AND event_count = 0 AND bootstrap_id IS NOT NULL AND last_operation_id IS NULL AND last_message_id IS NULL)
        OR
        (publication_revision > 1 AND previous_source_generation > 0 AND source_generation > previous_source_generation
         AND source_generation = previous_source_generation + event_count
         AND event_count BETWEEN 1 AND 4096 AND bootstrap_id IS NULL AND last_operation_id IS NOT NULL AND last_message_id IS NOT NULL)
    ),
    CONSTRAINT fk_unified_publication_bootstrap FOREIGN KEY (bootstrap_id, tenant_id, event_kind, aggregate_id, source_generation, artifact_hash)
        REFERENCES unified_auth_publication_bootstrap (bootstrap_id, tenant_id, event_kind, aggregate_id, initial_source_generation, artifact_hash) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_publication_last_event FOREIGN KEY (last_operation_id, last_message_id, tenant_id, event_kind, aggregate_id, source_generation)
        REFERENCES unified_auth_operation (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, next_generation) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_publication_event (
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    publication_revision BIGINT UNSIGNED NOT NULL,
    event_ordinal SMALLINT UNSIGNED NOT NULL,
    operation_id BINARY(16) NOT NULL,
    message_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    next_generation BIGINT UNSIGNED NOT NULL,
    change_digest BINARY(32) NOT NULL,
    PRIMARY KEY (tenant_id, event_kind, aggregate_id, publication_revision, event_ordinal),
    UNIQUE KEY uq_unified_publication_event_message (message_id),
    CONSTRAINT ck_unified_publication_event_ordinal CHECK (event_ordinal < 4096),
    CONSTRAINT fk_unified_publication_event_record FOREIGN KEY (tenant_id, event_kind, aggregate_id, publication_revision)
        REFERENCES unified_auth_publication_record (tenant_id, event_kind, aggregate_id, publication_revision) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_publication_event_source FOREIGN KEY (operation_id, message_id, tenant_id, event_kind, aggregate_id, previous_generation, next_generation, change_digest)
        REFERENCES unified_auth_operation (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, previous_generation, next_generation, change_digest) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_publication_head (
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    publication_revision BIGINT UNSIGNED NOT NULL,
    source_generation BIGINT UNSIGNED NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    commitment_hash BINARY(32) NOT NULL,
    PRIMARY KEY (tenant_id, event_kind, aggregate_id),
    CONSTRAINT fk_unified_head_record FOREIGN KEY (tenant_id, event_kind, aggregate_id, publication_revision, source_generation, artifact_hash, commitment_hash)
        REFERENCES unified_auth_publication_record (tenant_id, event_kind, aggregate_id, publication_revision, source_generation, artifact_hash, commitment_hash) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_publication_lease (
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_until BIGINT NULL,
    PRIMARY KEY (tenant_id, event_kind, aggregate_id),
    CONSTRAINT ck_unified_publication_lease_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_publication_lease_generation CHECK (lease_generation > 0 AND lease_generation < 18446744073709551615),
    CONSTRAINT ck_unified_publication_lease_owner CHECK (
        (lease_owner IS NULL AND lease_token IS NULL AND lease_until IS NULL)
        OR (lease_owner IS NOT NULL AND OCTET_LENGTH(lease_owner) > 0 AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
    ),
    CONSTRAINT fk_unified_publication_lease_head FOREIGN KEY (tenant_id, event_kind, aggregate_id)
        REFERENCES unified_auth_publication_head (tenant_id, event_kind, aggregate_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Stable claim identity makes an unknown COMMIT reconcilable. Claim identity
-- fields are immutable; released_at advances once in the same transaction that
-- clears the holder. Retention must preserve this anti-reuse/release evidence.
CREATE TABLE unified_auth_publication_lease_claim (
    lease_token BINARY(16) NOT NULL,
    authority_id BINARY(16) NOT NULL,
    authority_database VARBINARY(256) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    lease_owner VARBINARY(255) NOT NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_seconds SMALLINT UNSIGNED NOT NULL,
    claimed_at BIGINT NOT NULL,
    lease_until BIGINT NOT NULL,
    released_at BIGINT NULL,
    PRIMARY KEY (lease_token),
    UNIQUE KEY uq_unified_lease_claim_generation (tenant_id, event_kind, aggregate_id, lease_generation),
    CONSTRAINT ck_unified_lease_claim_database CHECK (OCTET_LENGTH(authority_database) BETWEEN 1 AND 256),
    CONSTRAINT ck_unified_lease_claim_owner CHECK (OCTET_LENGTH(lease_owner) BETWEEN 1 AND 255),
    CONSTRAINT ck_unified_lease_claim_generation CHECK (lease_generation > 0 AND lease_generation < 18446744073709551615),
    CONSTRAINT ck_unified_lease_claim_seconds CHECK (lease_seconds BETWEEN 1 AND 60),
    CONSTRAINT ck_unified_lease_claim_time CHECK (claimed_at > 0 AND lease_until = claimed_at + lease_seconds),
    CONSTRAINT ck_unified_lease_claim_release CHECK (released_at IS NULL OR released_at >= claimed_at),
    CONSTRAINT fk_unified_lease_claim_head FOREIGN KEY (tenant_id, event_kind, aggregate_id)
        REFERENCES unified_auth_publication_head (tenant_id, event_kind, aggregate_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

    UPDATE unified_auth_schema_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_auth_migrate_20261207000001();
DROP PROCEDURE unified_auth_migrate_20261207000001;
