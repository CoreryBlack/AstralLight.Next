-- UNVALIDATED ADDITIVE DRAFT. Startup does not execute migrations.
-- Drain and fence all business writers, verify the target and schema, take an
-- approved backup and prepare recovery before applying this increment. MySQL
-- DDL is not transactional; a partial run must be reconciled, never replayed.
-- Required variables: @unified_expected_database, @unified_expected_server_uuid,
-- @unified_run_id, @unified_artifact_sha256, @unified_base_artifact_sha256,
-- @unified_replay_artifact_sha256, @unified_approval_ref,
-- @unified_backup_ref, @unified_recovery_ref.

SELECT IF(COALESCE(DATABASE() IS NOT NULL AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY)=CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY)=CAST(@unified_expected_server_uuid AS BINARY),0),
    1, JSON_EXTRACT('sdk business ledger target mismatch','$')) AS target_preflight;

SET SESSION lock_wait_timeout=15;
SET SESSION autocommit=1;
DELIMITER $$
CREATE PROCEDURE unified_sdk_business_operation_migrate_20261210000013()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk business ledger preflight failed';
    END IF;
    IF @unified_run_id IS NULL OR NOT REGEXP_LIKE(@unified_run_id,'^[a-z0-9][a-z0-9_-]{7,63}$','c')
        OR @unified_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_base_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_base_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_replay_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@unified_replay_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk business ledger evidence missing';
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
        AND LOWER(TABLE_NAME) IN ('unified_auth_sdk_business_run','unified_auth_sdk_business_operation',
            'unified_auth_sdk_recovery_budget','unified_auth_sdk_recovery_ticket');
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk business namespace exists'; END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=DATABASE()
        AND LOWER(CONSTRAINT_NAME) IN ('ck_sdk_business_run_state','ck_sdk_business_identifiers',
            'ck_sdk_business_actor','ck_sdk_business_digests','ck_sdk_business_time',
            'ck_sdk_recovery_budget','ck_sdk_recovery_ids','ck_sdk_recovery_ticket');
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk business constraint namespace exists'; END IF;

    CREATE TABLE unified_auth_sdk_business_run (
        run_id VARBINARY(64) NOT NULL, server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL, artifact_sha256 BINARY(32) NOT NULL,
        base_artifact_sha256 BINARY(32) NOT NULL, replay_artifact_sha256 BINARY(32) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL, backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL, run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        started_at BIGINT NOT NULL, finished_at BIGINT NULL, PRIMARY KEY (run_id),
        CONSTRAINT ck_sdk_business_run_state CHECK ((run_state='STARTED' AND finished_at IS NULL)
            OR (run_state='APPLIED' AND finished_at IS NOT NULL))
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_sdk_business_run
        (run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,replay_artifact_sha256,
         approval_ref,backup_ref,recovery_ref,run_state,started_at,finished_at)
    VALUES (@unified_run_id,@@server_uuid,DATABASE(),UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256),UNHEX(@unified_replay_artifact_sha256),
        @unified_approval_ref,@unified_backup_ref,@unified_recovery_ref,'STARTED',UNIX_TIMESTAMP(),NULL);

    -- Correlation and duplicate exclusion only. The owner must write its real
    -- source and durable audit in this same transaction and verify them later.
    CREATE TABLE unified_auth_sdk_business_operation (
        app_id VARBINARY(64) NOT NULL, operation_id VARBINARY(64) NOT NULL,
        actor_user_id BINARY(16) NOT NULL, actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL, actor_tenant_id BINARY(16) NOT NULL,
        operation_digest BINARY(32) NOT NULL, request_digest BINARY(32) NOT NULL,
        result_digest BINARY(32) NOT NULL, recorded_at BIGINT NOT NULL,
        PRIMARY KEY (app_id,operation_id),
        CONSTRAINT ck_sdk_business_identifiers CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64
            AND OCTET_LENGTH(operation_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_sdk_business_actor CHECK (actor_user_id<>0x00000000000000000000000000000000
            AND actor_identity_card_id<>0x00000000000000000000000000000000
            AND actor_user_card_id<>0x00000000000000000000000000000000
            AND actor_tenant_id<>0x00000000000000000000000000000000),
        CONSTRAINT ck_sdk_business_digests CHECK (operation_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND request_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND result_digest<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_sdk_business_time CHECK (recorded_at>0)
    ) ENGINE=InnoDB;
    -- Recovery tickets are inserted and independently verified before the
    -- business transaction. Request accounts cannot delete/archive them.
    CREATE TABLE unified_auth_sdk_recovery_budget (
        app_id VARBINARY(64) NOT NULL, ticket_count INT UNSIGNED NOT NULL,
        PRIMARY KEY(app_id),
        CONSTRAINT ck_sdk_recovery_budget CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64
            AND ticket_count<=8192)
    ) ENGINE=InnoDB;
    CREATE TABLE unified_auth_sdk_recovery_ticket (
        app_id VARBINARY(64) NOT NULL, operation_id VARBINARY(64) NOT NULL,
        ticket_bytes VARBINARY(4096) NOT NULL, ticket_digest BINARY(32) NOT NULL,
        created_at BIGINT NOT NULL, PRIMARY KEY(app_id,operation_id),
        CONSTRAINT ck_sdk_recovery_ids CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64
            AND OCTET_LENGTH(operation_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_sdk_recovery_ticket CHECK (OCTET_LENGTH(ticket_bytes) BETWEEN 1 AND 4096
            AND ticket_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND created_at>0)
    ) ENGINE=InnoDB;
    UPDATE unified_auth_sdk_business_run SET run_state='APPLIED',finished_at=UNIX_TIMESTAMP()
        WHERE run_id=@unified_run_id AND run_state='STARTED';
    IF ROW_COUNT()<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk business marker conflict'; END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_locked=0;
END$$
CALL unified_sdk_business_operation_migrate_20261210000013()$$
DROP PROCEDURE unified_sdk_business_operation_migrate_20261210000013$$
DELIMITER ;
