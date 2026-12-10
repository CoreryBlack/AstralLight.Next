-- UNVALIDATED ADDITIVE DRAFT. Startup does not run DDL.
-- Fence and drain every old/new credential writer before applying. Existing
-- revocations require a separately approved offline reconciliation: they are
-- not backfilled or silently turned into delivery evidence. DDL autocommits;
-- a partial run or lost response is UNKNOWN and must not be blindly retried.
-- Required: @unified_expected_database, @unified_expected_server_uuid,
-- @unified_run_id, @unified_artifact_sha256, @unified_base_artifact_sha256,
-- @unified_credential_artifact_sha256, @unified_credential_op_artifact_sha256,
-- @unified_approval_ref, @unified_backup_ref, @unified_recovery_ref.

SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND @unified_expected_database IS NOT NULL
    AND CAST(DATABASE() AS BINARY) = CAST(@unified_expected_database AS BINARY)
    AND @unified_expected_server_uuid IS NOT NULL
    AND CAST(@@server_uuid AS BINARY) = CAST(@unified_expected_server_uuid AS BINARY), 0),
    1, JSON_EXTRACT('credential fence target preflight failed', '$')) AS target_preflight;

SET SESSION lock_wait_timeout = 15;
SET SESSION autocommit = 1;
DELIMITER $$
CREATE PROCEDURE unified_credential_fence_migrate_20261209000011()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 22
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence server preflight failed';
    END IF;
    IF @unified_run_id IS NULL
        OR NOT REGEXP_LIKE(@unified_run_id, '^[a-z0-9][a-z0-9_-]{7,63}$', 'c')
        OR @unified_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_base_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_base_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_credential_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_credential_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_credential_op_artifact_sha256 IS NULL
        OR NOT REGEXP_LIKE(@unified_credential_op_artifact_sha256, '^[0-9a-f]{64}$', 'c')
        OR @unified_approval_ref IS NULL OR OCTET_LENGTH(@unified_approval_ref) NOT BETWEEN 8 AND 512
        OR @unified_backup_ref IS NULL OR OCTET_LENGTH(@unified_backup_ref) NOT BETWEEN 8 AND 512
        OR @unified_recovery_ref IS NULL OR OCTET_LENGTH(@unified_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence evidence preflight failed';
    END IF;
    SET v_lock_name = CONCAT('astral-unified-', LEFT(SHA2(DATABASE(), 256), 32));
    SET v_lock_status = GET_LOCK(v_lock_name, 0);
    IF v_lock_status IS NULL OR v_lock_status <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified migration lock unavailable';
    END IF;

    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run;
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'base marker unknown'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_schema_run
        WHERE run_state='APPLIED' AND CAST(server_uuid AS BINARY)=CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY)=CAST(DATABASE() AS BINARY)
          AND artifact_sha256=UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'base marker mismatch'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_credential_revocation_schema_run;
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential marker unknown'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_credential_revocation_schema_run
        WHERE run_state='APPLIED' AND CAST(server_uuid AS BINARY)=CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY)=CAST(DATABASE() AS BINARY)
          AND artifact_sha256=UNHEX(@unified_credential_artifact_sha256)
          AND base_artifact_sha256=UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential marker mismatch'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_credential_op_schema_run;
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential operation marker unknown'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_credential_op_schema_run
        WHERE run_state='APPLIED' AND CAST(server_uuid AS BINARY)=CAST(@@server_uuid AS BINARY)
          AND CAST(database_name AS BINARY)=CAST(DATABASE() AS BINARY)
          AND artifact_sha256=UNHEX(@unified_credential_op_artifact_sha256)
          AND credential_artifact_sha256=UNHEX(@unified_credential_artifact_sha256)
          AND base_artifact_sha256=UNHEX(@unified_base_artifact_sha256);
    IF v_count <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential operation marker mismatch'; END IF;

    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
        AND LOWER(TABLE_NAME) IN ('unified_auth_credential_fence_schema_run',
            'unified_auth_credential_fence_intent','unified_auth_credential_fence_outbox',
            'unified_auth_credential_fence_inbox');
    IF v_count <> 0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence namespace exists'; END IF;
    -- MySQL CHECK and foreign-key names share schema-level namespaces. Catch
    -- collisions before the first autocommitting CREATE TABLE.
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA=DATABASE() AND LOWER(CONSTRAINT_NAME) IN (
            'ck_unified_cred_fence_schema_state',
            'ck_unified_cred_fence_intent_ids','fk_unified_cred_fence_intent_source',
            'ck_unified_cred_fence_outbox_ids','ck_unified_cred_fence_outbox_wire',
            'ck_unified_cred_fence_outbox_state','ck_unified_cred_fence_outbox_lease',
            'ck_unified_cred_fence_outbox_generation','ck_unified_cred_fence_outbox_time',
            'fk_unified_cred_fence_source','fk_unified_cred_fence_outbox_intent',
            'ck_unified_cred_fence_inbox_ids',
            'ck_unified_cred_fence_inbox_state','ck_unified_cred_fence_inbox_lease',
            'ck_unified_cred_fence_inbox_generation','ck_unified_cred_fence_inbox_applied',
            'ck_unified_cred_fence_inbox_time','fk_unified_cred_fence_inbox_source');
    IF v_count <> 0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence constraint namespace exists'; END IF;
    SELECT COUNT(*) INTO v_count FROM unified_auth_credential_revocation;
    IF v_count <> 0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'existing revocations require offline reconciliation'; END IF;

    CREATE TABLE unified_auth_credential_fence_schema_run (
        run_id VARBINARY(64) NOT NULL,
        server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL,
        artifact_sha256 BINARY(32) NOT NULL,
        base_artifact_sha256 BINARY(32) NOT NULL,
        credential_artifact_sha256 BINARY(32) NOT NULL,
        credential_op_artifact_sha256 BINARY(32) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL,
        backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL,
        run_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        started_at BIGINT NOT NULL,
        finished_at BIGINT NULL,
        PRIMARY KEY (run_id),
        CONSTRAINT ck_unified_cred_fence_schema_state CHECK (
            (run_state='STARTED' AND finished_at IS NULL)
            OR (run_state='APPLIED' AND finished_at IS NOT NULL))
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_credential_fence_schema_run
        (run_id,server_uuid,database_name,artifact_sha256,base_artifact_sha256,
         credential_artifact_sha256,credential_op_artifact_sha256,approval_ref,backup_ref,
         recovery_ref,run_state,started_at,finished_at)
    VALUES (@unified_run_id,@@server_uuid,DATABASE(),UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256),UNHEX(@unified_credential_artifact_sha256),
        UNHEX(@unified_credential_op_artifact_sha256),@unified_approval_ref,@unified_backup_ref,
        @unified_recovery_ref,'STARTED',UNIX_TIMESTAMP(),NULL);

    -- The source writer inserts this intent in the revocation transaction.
    -- Relay and consumer roles must not update or delete it; the schema alone
    -- cannot establish that operational privilege separation.
    CREATE TABLE unified_auth_credential_fence_intent (
        operation_id BINARY(16) NOT NULL,
        wire_sha256 BINARY(32) NOT NULL,
        PRIMARY KEY (operation_id),
        CONSTRAINT ck_unified_cred_fence_intent_ids CHECK (
            operation_id<>0x00000000000000000000000000000000
            AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT fk_unified_cred_fence_intent_source FOREIGN KEY (operation_id)
            REFERENCES unified_auth_credential_revocation(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

    CREATE TABLE unified_auth_credential_fence_outbox (
        message_id BINARY(16) NOT NULL,
        wire_envelope MEDIUMBLOB NOT NULL,
        wire_sha256 BINARY(32) NOT NULL,
        delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        lease_owner VARBINARY(255) NULL,
        lease_token BINARY(16) NULL,
        lease_generation BIGINT UNSIGNED NOT NULL,
        lease_until BIGINT NULL,
        attempt_count INT UNSIGNED NOT NULL,
        available_at BIGINT NOT NULL,
        PRIMARY KEY (message_id),
        KEY ix_unified_cred_fence_outbox_work (delivery_state,available_at,message_id),
        KEY ix_unified_cred_fence_outbox_recovery (delivery_state,lease_until,message_id),
        CONSTRAINT ck_unified_cred_fence_outbox_ids CHECK (
            message_id<>0x00000000000000000000000000000000
            AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_unified_cred_fence_outbox_wire CHECK (OCTET_LENGTH(wire_envelope) BETWEEN 1 AND 65536),
        CONSTRAINT ck_unified_cred_fence_outbox_state CHECK (delivery_state IN ('PENDING','LEASED','SENDING','DELIVERED','IN_DOUBT','QUARANTINED')),
        CONSTRAINT ck_unified_cred_fence_outbox_lease CHECK (
            (delivery_state IN ('LEASED','SENDING') AND lease_owner IS NOT NULL AND OCTET_LENGTH(lease_owner) BETWEEN 1 AND 255
             AND lease_token IS NOT NULL AND lease_token<>0x00000000000000000000000000000000
             AND lease_until IS NOT NULL AND lease_until>0)
            OR (delivery_state<>'LEASED' AND delivery_state<>'SENDING' AND lease_owner IS NULL AND lease_until IS NULL)),
        CONSTRAINT ck_unified_cred_fence_outbox_generation CHECK (
            (lease_generation=0 AND attempt_count=0 AND lease_token IS NULL AND delivery_state='PENDING')
            OR (lease_generation>0 AND lease_generation=attempt_count AND attempt_count<=8 AND lease_token IS NOT NULL
                AND lease_token<>0x00000000000000000000000000000000)),
        CONSTRAINT ck_unified_cred_fence_outbox_time CHECK (available_at>0),
        CONSTRAINT fk_unified_cred_fence_source FOREIGN KEY (message_id)
            REFERENCES unified_auth_credential_revocation(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_cred_fence_outbox_intent FOREIGN KEY (message_id)
            REFERENCES unified_auth_credential_fence_intent(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

    CREATE TABLE unified_auth_credential_fence_inbox (
        node_region VARBINARY(64) NOT NULL,
        node_id VARBINARY(128) NOT NULL,
        message_id BINARY(16) NOT NULL,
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
        KEY ix_unified_cred_fence_inbox_recovery (node_region,node_id,receipt_state,lease_until),
        CONSTRAINT ck_unified_cred_fence_inbox_ids CHECK (
            OCTET_LENGTH(node_region) BETWEEN 1 AND 64 AND OCTET_LENGTH(node_id) BETWEEN 1 AND 128
            AND message_id<>0x00000000000000000000000000000000
            AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_unified_cred_fence_inbox_state CHECK (receipt_state IN ('PENDING','PROCESSING','APPLIED','QUARANTINED')),
        CONSTRAINT ck_unified_cred_fence_inbox_lease CHECK (
            (receipt_state='PROCESSING' AND lease_owner IS NOT NULL AND OCTET_LENGTH(lease_owner) BETWEEN 1 AND 255
             AND lease_token IS NOT NULL AND lease_token<>0x00000000000000000000000000000000
             AND lease_until IS NOT NULL AND lease_until>0)
            OR (receipt_state<>'PROCESSING' AND lease_owner IS NULL AND lease_until IS NULL)),
        CONSTRAINT ck_unified_cred_fence_inbox_generation CHECK (
            (lease_generation=0 AND attempt_count=0 AND lease_token IS NULL AND receipt_state='PENDING')
            OR (lease_generation>0 AND lease_generation=attempt_count AND attempt_count<=8 AND lease_token IS NOT NULL
                AND lease_token<>0x00000000000000000000000000000000)),
        CONSTRAINT ck_unified_cred_fence_inbox_applied CHECK (
            (receipt_state='APPLIED' AND applied_at IS NOT NULL AND applied_at>=received_at)
            OR (receipt_state<>'APPLIED' AND applied_at IS NULL)),
        CONSTRAINT ck_unified_cred_fence_inbox_time CHECK (received_at>0),
        CONSTRAINT fk_unified_cred_fence_inbox_source FOREIGN KEY (message_id)
            REFERENCES unified_auth_credential_fence_outbox(message_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

    UPDATE unified_auth_credential_fence_schema_run SET run_state='APPLIED', finished_at=UNIX_TIMESTAMP()
        WHERE run_id=@unified_run_id AND run_state='STARTED';
    IF ROW_COUNT() <> 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'credential fence marker conflict'; END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_credential_fence_migrate_20261209000011();
DROP PROCEDURE unified_credential_fence_migrate_20261209000011;
