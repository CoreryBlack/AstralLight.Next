-- Independent sensitive-read audit migration; never run automatically.
-- MySQL DDL commits implicitly. A partial or unknown run must be reconciled
-- before an approved restore or forward fix; never blindly rerun this file.
-- Operators must independently check the target, hashes, writer fencing,
-- approval and backup/recovery before executing this file.

SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;
DELIMITER $$
CREATE PROCEDURE unified_sensitive_read_migrate_20261209000008()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read server preflight failed';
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read evidence preflight failed';
    END IF;

    SET v_lock_name = CONCAT('astral-unified-', LEFT(SHA2(DATABASE(), 256), 32));
    SET v_lock_status = GET_LOCK(v_lock_name, 0);
    IF v_lock_status IS NULL OR v_lock_status <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration lock unavailable';
    END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run
        WHERE run_state = 'APPLIED'
          AND CAST(server_uuid AS BINARY) = CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY) = CAST(DATABASE() AS BINARY)
          AND artifact_sha256 = UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 OR (SELECT COUNT(*) FROM unified_auth_schema_run) <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified baseline marker mismatch';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) IN
            ('unified_auth_sensitive_read_run', 'unified_auth_sensitive_read_audit');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read namespace exists';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND LEFT(LOWER(CONSTRAINT_NAME), 26) = 'ck_unified_sensitive_read_';
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read constraint namespace exists';
    END IF;

    CREATE TABLE unified_auth_sensitive_read_run (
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
        CONSTRAINT ck_unified_sensitive_read_run_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_sensitive_read_run
        (run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,
         approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at)
    VALUES (@unified_run_id,@@server_uuid,DATABASE(),UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256),@unified_approval_ref,@unified_backup_ref,
        @unified_recovery_ref,'STARTED',UNIX_TIMESTAMP(),NULL);

    -- Records an authorized attempt, not proof the response reached a client.
    -- No bearer tokens, rule bodies, or response bodies are stored. No FK may
    -- erase audit history or acquire locks ahead of the established owner.
    CREATE TABLE unified_auth_sensitive_read_audit (
        audit_id BINARY(16) NOT NULL,
        tenant_id BINARY(16) NOT NULL,
        actor_user_id BINARY(16) NOT NULL,
        actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL,
        session_id BINARY(16) NOT NULL,
        target_id BINARY(16) NOT NULL,
        resource_type VARBINARY(64) NOT NULL,
        action_code VARBINARY(64) NOT NULL,
        request_sha256 BINARY(32) NOT NULL,
        output_sha256 BINARY(32) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (audit_id),
        KEY ix_unified_sensitive_read_tenant_time (tenant_id,created_at,audit_id),
        CONSTRAINT ck_unified_sensitive_read_ids CHECK (
            audit_id <> 0x00000000000000000000000000000000
            AND tenant_id <> 0x00000000000000000000000000000000
            AND actor_user_id <> 0x00000000000000000000000000000000
            AND actor_identity_card_id <> 0x00000000000000000000000000000000
            AND actor_user_card_id <> 0x00000000000000000000000000000000
            AND session_id <> 0x00000000000000000000000000000000
            AND target_id <> 0x00000000000000000000000000000000
        ),
        CONSTRAINT ck_unified_sensitive_read_resource CHECK (OCTET_LENGTH(resource_type) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sensitive_read_action CHECK (OCTET_LENGTH(action_code) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sensitive_read_time CHECK (created_at > 0)
    ) ENGINE=InnoDB;
    UPDATE unified_auth_sensitive_read_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'sensitive read marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_sensitive_read_migrate_20261209000008();
DROP PROCEDURE unified_sensitive_read_migrate_20261209000008;
