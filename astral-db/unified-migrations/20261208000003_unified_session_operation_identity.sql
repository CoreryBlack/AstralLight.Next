-- UNVALIDATED ADDITIVE DRAFT. This migration is not run by service startup.
-- Apply only to the approved writer after baseline reconciliation, with all
-- session writers stopped and the four session-operation tables empty.
-- Existing operations require a separately reviewed offline migration; this
-- script does not backfill, delete, relabel or resolve conflicting records.
--
-- MySQL DDL commits implicitly. STARTED, a remaining routine, a partial schema
-- or a lost connection is UNKNOWN. Reconcile the original run and use an
-- approved restore/forward-fix; never rerun or DROP objects to force success.
-- The caller independently verifies both SQL artifact hashes and the backup,
-- recovery and approval evidence. Never run with mysql --force.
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
DELIMITER $$
CREATE PROCEDURE unified_session_op_migrate_20261208000003()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation server preflight failed';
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation evidence preflight failed';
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
            ('unified_auth_session_operation_schema_run', 'unified_auth_session_operation_key');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation namespace exists';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND (LEFT(LOWER(CONSTRAINT_NAME), 22) = 'ck_unified_session_op_'
            OR LEFT(LOWER(CONSTRAINT_NAME), 22) = 'fk_unified_session_op_');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation constraint namespace exists';
    END IF;

    -- The required stop of all writers is an external precondition. These
    -- checks detect existing records but do not fence another live writer.
    SELECT (SELECT COUNT(*) FROM unified_auth_session_issue)
         + (SELECT COUNT(*) FROM unified_auth_session_refresh)
         + (SELECT COUNT(*) FROM unified_auth_session_rotation)
         + (SELECT COUNT(*) FROM unified_auth_session_logout) INTO v_count;
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'existing session operations require offline migration';
    END IF;

    CREATE TABLE unified_auth_session_operation_schema_run (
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
        CONSTRAINT ck_unified_session_op_schema_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_session_operation_schema_run
        (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
         approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256), @unified_approval_ref, @unified_backup_ref,
        @unified_recovery_ref, 'STARTED', UNIX_TIMESTAMP(), NULL);

    -- A switch deliberately uses one SWITCH identity for both its rotation
    -- and refresh records. This table never stores credentials or token bytes.
    -- User ownership is proved by the exact source/session in the same writer
    -- transaction. A user FK here would take a shared user lock before the
    -- session-family lock and deadlock concurrent refresh/logout writers.
    CREATE TABLE unified_auth_session_operation_key (
        operation_id BINARY(16) NOT NULL,
        operation_kind VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        user_id BINARY(16) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_session_op_user (user_id, created_at),
        CONSTRAINT ck_unified_session_op_id CHECK (operation_id <> X'00000000000000000000000000000000'),
        CONSTRAINT ck_unified_session_op_user CHECK (user_id <> X'00000000000000000000000000000000'),
        CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT')),
        CONSTRAINT ck_unified_session_op_time CHECK (created_at > 0)
    ) ENGINE=InnoDB;

    UPDATE unified_auth_session_operation_schema_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'session operation marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_session_op_migrate_20261208000003();
DROP PROCEDURE unified_session_op_migrate_20261208000003;
