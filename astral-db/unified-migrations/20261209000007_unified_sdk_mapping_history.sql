-- Add an append-only generation history for unified SDK mapping keys.
-- Run only with all mapping writers stopped and externally fenced. This
-- migration accepts an empty 06 mapping namespace; it never invents history.
-- MySQL DDL implicitly commits. STARTED, partial DDL or a lost response is
-- UNKNOWN and must be reconciled before an approved restore/forward-fix.
-- Required session variables are the usual unified target/evidence variables
-- plus @unified_mapping_artifact_sha256. Independently verify target, both
-- predecessor hashes, writer fence, approval, backup and recovery first.

SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;
DELIMITER $$
CREATE PROCEDURE unified_sdk_history_migrate_20261209000007()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 22
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history server preflight failed';
    END IF;
    IF @unified_run_id IS NULL
        OR NOT REGEXP_LIKE(@unified_run_id, '^[a-z0-9][a-z0-9_-]{7,63}$', 'c')
        OR @unified_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_base_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_base_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_mapping_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_mapping_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history evidence preflight failed';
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
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_mapping_schema_run;
    IF v_count <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping marker unknown';
    END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_mapping_schema_run
        WHERE run_state = 'APPLIED'
          AND CAST(server_uuid AS BINARY) = CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY) = CAST(DATABASE() AS BINARY)
          AND artifact_sha256 = UNHEX(@unified_mapping_artifact_sha256)
          AND base_artifact_sha256 = UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping marker mismatch';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) IN
            ('unified_auth_sdk_mapping_history_run', 'unified_auth_sdk_mapping_history');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history namespace exists';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND LEFT(LOWER(CONSTRAINT_NAME), 23) = 'ck_unified_sdk_history_';
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history constraint namespace exists';
    END IF;
    SELECT (SELECT COUNT(*) FROM unified_auth_sdk_mapping_change)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_application)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_subject)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_tenant) INTO v_count;
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping namespace is not empty';
    END IF;

    CREATE TABLE unified_auth_sdk_mapping_history_run (
        run_id VARBINARY(64) NOT NULL,
        server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL,
        artifact_sha256 BINARY(32) NOT NULL,
        base_artifact_sha256 BINARY(32) NOT NULL,
        mapping_artifact_sha256 BINARY(32) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL,
        backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL,
        run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        started_at BIGINT NOT NULL,
        finished_at BIGINT NULL,
        PRIMARY KEY (run_id),
        CONSTRAINT ck_unified_sdk_history_run_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_sdk_mapping_history_run
        (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
         mapping_artifact_sha256, approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256), UNHEX(@unified_mapping_artifact_sha256),
        @unified_approval_ref, @unified_backup_ref, @unified_recovery_ref, 'STARTED', UNIX_TIMESTAMP(), NULL);

    -- The source, signed change and this row are committed together. Runtime
    -- DB roles must deny UPDATE/DELETE on this history; the latest generation
    -- is not trustworthy if privileged writers can erase committed history.
    CREATE TABLE unified_auth_sdk_mapping_history (
        key_digest BINARY(32) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        operation_id BINARY(16) NOT NULL,
        record_digest BINARY(32) NOT NULL,
        scope_bytes VARBINARY(1024) NOT NULL,
        PRIMARY KEY (key_digest, generation),
        UNIQUE KEY ux_unified_sdk_history_operation (operation_id),
        CONSTRAINT ck_unified_sdk_history_generation CHECK
            (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_history_scope CHECK (OCTET_LENGTH(scope_bytes) BETWEEN 1 AND 1024)
    ) ENGINE=InnoDB;
    SELECT (SELECT COUNT(*) FROM unified_auth_sdk_mapping_change)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_application)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_subject)
         + (SELECT COUNT(*) FROM unified_auth_sdk_mapping_tenant) INTO v_count;
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk mapping changed during migration';
    END IF;
    UPDATE unified_auth_sdk_mapping_history_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sdk history marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_sdk_history_migrate_20261209000007();
DROP PROCEDURE unified_sdk_history_migrate_20261209000007;
