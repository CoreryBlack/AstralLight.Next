-- UNVALIDATED ADDITIVE DRAFT; startup never executes this DDL.
-- Drain and fence all old SDK replay writers and GC operators first. This
-- migration accepts only empty replay claim/clock tables and never backfills
-- a counter from unknown history. A partial DDL run is UNKNOWN; reconcile it.
-- Required session variables: @unified_expected_database,
-- @unified_expected_server_uuid, @unified_run_id, @unified_artifact_sha256,
-- @unified_base_artifact_sha256, @unified_replay_artifact_sha256,
-- @unified_approval_ref, @unified_backup_ref, @unified_recovery_ref.

SELECT IF(COALESCE(DATABASE() IS NOT NULL AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY)=CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY)=CAST(@unified_expected_server_uuid AS BINARY),0),
    1, JSON_EXTRACT('sdk replay retention target mismatch','$')) AS target_preflight;

SET SESSION lock_wait_timeout=15;
SET SESSION autocommit=1;
DELIMITER $$
CREATE PROCEDURE unified_sdk_replay_retention_migrate_20261209000012()
SQL SECURITY INVOKER
BEGIN
    DECLARE v_lock_name VARCHAR(64);
    DECLARE v_locked INT DEFAULT 0;
    DECLARE v_count BIGINT DEFAULT 0;
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        IF v_locked=1 THEN DO RELEASE_LOCK(v_lock_name); END IF;
        RESIGNAL;
    END;
    IF DATABASE() IS NULL OR @unified_expected_database IS NULL
        OR CAST(DATABASE() AS BINARY)<>CAST(@unified_expected_database AS BINARY)
        OR @unified_expected_server_uuid IS NULL
        OR CAST(@@server_uuid AS BINARY)<>CAST(@unified_expected_server_uuid AS BINARY)
        OR VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(),'.',3),'.',-1) AS UNSIGNED)<16
        OR @@SESSION.foreign_key_checks<>1 OR @@GLOBAL.read_only<>0 OR @@GLOBAL.super_read_only<>0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES',@@SESSION.sql_mode)=0
            AND FIND_IN_SET('STRICT_ALL_TABLES',@@SESSION.sql_mode)=0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk replay retention preflight failed';
    END IF;
    IF @unified_run_id IS NULL OR NOT REGEXP_LIKE(@unified_run_id,'^[a-z0-9][a-z0-9_-]{7,63}$','c')
        OR @unified_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_base_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_base_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_replay_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_replay_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk replay retention evidence missing';
    END IF;
    SET v_lock_name=CONCAT('astral-unified-',LEFT(SHA2(DATABASE(),256),32));
    SET v_locked=GET_LOCK(v_lock_name,0);
    IF v_locked IS NULL OR v_locked<>1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='unified migration lock unavailable';
    END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run;
    IF v_count<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='base marker unknown'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run WHERE run_state='APPLIED'
        AND CAST(server_uuid AS BINARY)=CAST(@@server_uuid AS BINARY)
        AND CAST(database_name AS BINARY)=CAST(DATABASE() AS BINARY)
        AND artifact_sha256=UNHEX(@unified_base_artifact_sha256);
    IF v_count<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='base marker mismatch'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_replay_schema_run;
    IF v_count<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='replay marker unknown'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_replay_schema_run WHERE run_state='APPLIED'
        AND CAST(server_uuid AS BINARY)=CAST(@@server_uuid AS BINARY)
        AND CAST(database_name AS BINARY)=CAST(DATABASE() AS BINARY)
        AND artifact_sha256=UNHEX(@unified_replay_artifact_sha256)
        AND base_artifact_sha256=UNHEX(@unified_base_artifact_sha256);
    IF v_count<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='replay marker mismatch'; END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
        AND LOWER(TABLE_NAME) IN ('unified_auth_sdk_replay_retention_run',
            'unified_auth_sdk_replay_budget','unified_auth_sdk_replay_gc');
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk retention namespace exists'; END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=DATABASE()
        AND LOWER(CONSTRAINT_NAME) IN ('ck_sdk_retention_run_state','ck_sdk_replay_budget',
            'ck_sdk_replay_gc_ids','ck_sdk_replay_gc_times','ck_sdk_replay_gc_count');
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk retention constraint namespace exists'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_replay_claim;
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='existing replay claims need offline reconciliation'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_sdk_replay_clock;
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='existing replay clocks need offline reconciliation'; END IF;

    CREATE TABLE unified_auth_sdk_replay_retention_run (
        run_id VARBINARY(64) NOT NULL, server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL, artifact_sha256 BINARY(32) NOT NULL,
        base_artifact_sha256 BINARY(32) NOT NULL, replay_artifact_sha256 BINARY(32) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL, backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL, run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        started_at BIGINT NOT NULL, finished_at BIGINT NULL, PRIMARY KEY (run_id),
        CONSTRAINT ck_sdk_retention_run_state CHECK ((run_state='STARTED' AND finished_at IS NULL)
            OR (run_state='APPLIED' AND finished_at IS NOT NULL))
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_sdk_replay_retention_run
        (run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,replay_artifact_sha256,
         approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at)
    VALUES (@unified_run_id,@@server_uuid,DATABASE(),UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256),UNHEX(@unified_replay_artifact_sha256),
        @unified_approval_ref,@unified_backup_ref,@unified_recovery_ref,'STARTED',UNIX_TIMESTAMP(),NULL);

    CREATE TABLE unified_auth_sdk_replay_budget (
        app_id VARBINARY(64) NOT NULL, claim_count INT UNSIGNED NOT NULL,
        PRIMARY KEY (app_id),
        CONSTRAINT ck_sdk_replay_budget CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64 AND claim_count<=8192)
    ) ENGINE=InnoDB;
    -- Retained audit is itself capped by the GC owner. It is never deleted by
    -- the SDK request account; archive/extension is a separate approval.
    CREATE TABLE unified_auth_sdk_replay_gc (
        operation_id BINARY(16) NOT NULL, app_id VARBINARY(64) NOT NULL,
        batch_limit INT UNSIGNED NOT NULL, cutoff BIGINT NOT NULL,
        deleted_count INT UNSIGNED NOT NULL, deleted_sha256 BINARY(32) NOT NULL,
        committed_at BIGINT NOT NULL, PRIMARY KEY (operation_id),
        KEY ix_sdk_replay_gc_app (app_id,committed_at,operation_id),
        CONSTRAINT ck_sdk_replay_gc_ids CHECK (operation_id<>0x00000000000000000000000000000000
            AND OCTET_LENGTH(app_id) BETWEEN 1 AND 64
            AND deleted_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_sdk_replay_gc_times CHECK (cutoff>0 AND committed_at>=cutoff),
        CONSTRAINT ck_sdk_replay_gc_count CHECK (batch_limit BETWEEN 1 AND 256 AND deleted_count<=batch_limit)
    ) ENGINE=InnoDB;
    UPDATE unified_auth_sdk_replay_retention_run SET run_state='APPLIED',finished_at=UNIX_TIMESTAMP()
        WHERE run_id=@unified_run_id AND run_state='STARTED';
    IF ROW_COUNT()<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk retention marker conflict'; END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_locked=0;
END$$
DELIMITER ;
CALL unified_sdk_replay_retention_migrate_20261209000012();
DROP PROCEDURE unified_sdk_replay_retention_migrate_20261209000012;
