-- Add the Identity-owned, bounded security-access audit store.
-- This is an independently applied migration, not service startup DDL.
-- DDL is not transactional: an interrupted run is UNKNOWN until reconciled.
-- The operator must independently verify the target, hashes, approvals,
-- backup/recovery evidence, and stop competing schema writers before running.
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
DELIMITER $$
CREATE PROCEDURE unified_identity_security_migrate_20261208000004()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security server preflight failed';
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security evidence preflight failed';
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
            ('unified_auth_identity_security_schema_run', 'unified_auth_identity_security_audit');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security namespace exists';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND LEFT(LOWER(CONSTRAINT_NAME), 24) = 'ck_unified_identity_sec_';
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security constraint namespace exists';
    END IF;

    CREATE TABLE unified_auth_identity_security_schema_run (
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
        CONSTRAINT ck_unified_identity_sec_schema_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_identity_security_schema_run
        (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
         approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256), @unified_approval_ref, @unified_backup_ref,
        @unified_recovery_ref, 'STARTED', UNIX_TIMESTAMP(), NULL);

    -- A security-access audit is not an authorization grant. Input/output
    -- bytes use the event's versioned canonical encoding and contain no
    -- password, verifier or bearer token. No FK changes the established
    -- credential/identity lock order or erases audit when a subject is retired.
    CREATE TABLE unified_auth_identity_security_audit (
        operation_id BINARY(16) NOT NULL,
        event_kind VARBINARY(32) NOT NULL,
        user_id BINARY(16) NOT NULL,
        identity_card_id BINARY(16) NOT NULL,
        identity_generation BIGINT UNSIGNED NOT NULL,
        credential_id BINARY(16) NOT NULL,
        credential_generation BIGINT UNSIGNED NOT NULL,
        input_bytes VARBINARY(256) NOT NULL,
        input_digest BINARY(32) NOT NULL,
        output_bytes VARBINARY(16384) NOT NULL,
        output_digest BINARY(32) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_identity_sec_actor (user_id, created_at),
        CONSTRAINT ck_unified_identity_sec_operation CHECK (operation_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_user CHECK (user_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_card CHECK (identity_card_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_id_generation CHECK (identity_generation > 0 AND identity_generation < 18446744073709551615),
        CONSTRAINT ck_unified_identity_sec_credential CHECK (credential_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
        CONSTRAINT ck_unified_identity_sec_kind CHECK (OCTET_LENGTH(event_kind) BETWEEN 1 AND 32),
        CONSTRAINT ck_unified_identity_sec_input CHECK (OCTET_LENGTH(input_bytes) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_identity_sec_output CHECK (OCTET_LENGTH(output_bytes) BETWEEN 1 AND 16384),
        CONSTRAINT ck_unified_identity_sec_time CHECK (created_at > 0)
    ) ENGINE=InnoDB;

    UPDATE unified_auth_identity_security_schema_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity security marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_identity_security_migrate_20261208000004();
DROP PROCEDURE unified_identity_security_migrate_20261208000004;
