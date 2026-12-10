-- Add the unified SDK mapping source and its transaction-bound audit ledger.
-- This artifact is not run at startup. MySQL DDL implicitly commits; an
-- interrupted run is UNKNOWN and must be reconciled before recovery.
-- Operator-supplied variables: @unified_expected_database,
-- @unified_expected_server_uuid, @unified_run_id, @unified_artifact_sha256,
-- @unified_base_artifact_sha256, @unified_approval_ref, @unified_backup_ref,
-- @unified_recovery_ref. Independently verify target, hashes, writer fencing,
-- approval and backup/recovery before applying. No mappings are created here.

SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;
DELIMITER $$
CREATE PROCEDURE unified_sdk_mapping_migrate_20261209000006()
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock_name VARCHAR(64);
    DECLARE v_lock_status INT DEFAULT 0;
    DECLARE v_count BIGINT DEFAULT 0;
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping server preflight failed';
    END IF;
    IF @unified_run_id IS NULL
        OR NOT REGEXP_LIKE(@unified_run_id, '^[a-z0-9][a-z0-9_-]{7,63}$', 'c')
        OR @unified_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_base_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_base_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping evidence preflight failed';
    END IF;

    SET v_lock_name = CONCAT('astral-unified-', LEFT(SHA2(DATABASE(), 256), 32));
    SET v_lock_status = GET_LOCK(v_lock_name, 0);
    IF v_lock_status IS NULL OR v_lock_status <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration lock unavailable';
    END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run;
    IF v_count <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified baseline marker unknown';
    END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run
        WHERE run_state = 'APPLIED'
          AND CAST(server_uuid AS BINARY) = CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY) = CAST(DATABASE() AS BINARY)
          AND artifact_sha256 = UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified baseline marker mismatch';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) IN
            ('unified_auth_sdk_mapping_schema_run', 'unified_auth_sdk_mapping_change',
             'unified_auth_sdk_mapping_application', 'unified_auth_sdk_mapping_subject',
             'unified_auth_sdk_mapping_tenant');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping namespace exists';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND LEFT(LOWER(CONSTRAINT_NAME), 23) = 'ck_unified_sdk_mapping_';
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping constraint namespace exists';
    END IF;

    CREATE TABLE unified_auth_sdk_mapping_schema_run (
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
        CONSTRAINT ck_unified_sdk_mapping_schema_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_sdk_mapping_schema_run
        (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
         approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256), @unified_approval_ref, @unified_backup_ref,
        @unified_recovery_ref, 'STARTED', UNIX_TIMESTAMP(), NULL);

    -- The complete canonical record is retained alongside the signed admission
    -- and actor/request/decision correlation. Source mutation and this ledger
    -- must be written by the authorized owner in the same transaction.
    CREATE TABLE unified_auth_sdk_mapping_change (
        operation_id BINARY(16) NOT NULL,
        app_id VARBINARY(64) NOT NULL,
        kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        record_bytes VARBINARY(2048) NOT NULL,
        record_digest BINARY(32) NOT NULL,
        actor_user_id BINARY(16) NOT NULL,
        actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL,
        actor_tenant_id BINARY(16) NOT NULL,
        target_tenant_id BINARY(16) NOT NULL,
        scope_id BINARY(16) NOT NULL,
        database_fingerprint BINARY(32) NOT NULL,
        scope_digest BINARY(32) NOT NULL,
        request_digest BINARY(32) NOT NULL,
        decisions_digest BINARY(32) NOT NULL,
        issued_at BIGINT NOT NULL,
        valid_until BIGINT NOT NULL,
        recorded_at BIGINT NOT NULL,
        signature BINARY(64) NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_sdk_mapping_change_app (app_id, recorded_at),
        CONSTRAINT ck_unified_sdk_mapping_change_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_change_kind CHECK (kind IN ('APPLICATION', 'SUBJECT', 'TENANT')),
        CONSTRAINT ck_unified_sdk_mapping_change_bytes CHECK (OCTET_LENGTH(record_bytes) BETWEEN 1 AND 2048),
        CONSTRAINT ck_unified_sdk_mapping_change_time CHECK (issued_at > 0 AND recorded_at >= issued_at AND recorded_at < valid_until)
    ) ENGINE=InnoDB;

    CREATE TABLE unified_auth_sdk_mapping_application (
        app_id VARBINARY(64) NOT NULL,
        registration_digest BINARY(32) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id),
        CONSTRAINT ck_unified_sdk_mapping_app_id CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_app_generation CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_app_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_app_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

    -- Actor mappings use the current card's tenant; object-owner mappings use
    -- the independently confirmed target tenant. Identifiers are byte-exact.
    CREATE TABLE unified_auth_sdk_mapping_subject (
        app_id VARBINARY(64) NOT NULL,
        scope_tenant_id BINARY(16) NOT NULL,
        issuer VARBINARY(256) NOT NULL,
        subject VARBINARY(256) NOT NULL,
        user_id BINARY(16) NOT NULL,
        identity_card_id BINARY(16) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id, scope_tenant_id, issuer, subject),
        KEY ix_unified_sdk_mapping_subject_user (user_id, scope_tenant_id),
        CONSTRAINT ck_unified_sdk_mapping_subject_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_subject_issuer CHECK (OCTET_LENGTH(issuer) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_subject_name CHECK (OCTET_LENGTH(subject) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_subject_gen CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_subject_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_subject_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

    CREATE TABLE unified_auth_sdk_mapping_tenant (
        app_id VARBINARY(64) NOT NULL,
        external_tenant_id VARBINARY(256) NOT NULL,
        tenant_id BINARY(16) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id, external_tenant_id),
        KEY ix_unified_sdk_mapping_tenant_target (tenant_id),
        CONSTRAINT ck_unified_sdk_mapping_tenant_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_tenant_external CHECK (OCTET_LENGTH(external_tenant_id) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_tenant_gen CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_tenant_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_tenant_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

    UPDATE unified_auth_sdk_mapping_schema_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_sdk_mapping_migrate_20261209000006();
DROP PROCEDURE unified_sdk_mapping_migrate_20261209000006;
