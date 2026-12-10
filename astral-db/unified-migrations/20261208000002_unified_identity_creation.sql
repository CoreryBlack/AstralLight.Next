-- UNVALIDATED ADDITIVE DRAFT. This migration is not part of automatic startup.
-- Apply only after the baseline schema AND reviewed initialization have been
-- reconciled. Stop writers; independently verify the writer, artifact hashes,
-- approval, backup and recovery plan. Never run with mysql --force.
--
-- MySQL DDL commits implicitly. STARTED, a surviving routine, an incomplete
-- schema or a lost connection is UNKNOWN. Reconcile before any retry; never
-- DROP objects or rerun merely to force success. The supplied digests are
-- recorded, not self-verified by MySQL.
--
-- Required non-secret session variables: @unified_expected_database,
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
CREATE PROCEDURE unified_identity_migrate_20261208000002()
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified identity target mismatch';
    END IF;
    IF VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(), '.', 3), '.', -1) AS UNSIGNED) < 16
        OR @@SESSION.foreign_key_checks <> 1 OR @@GLOBAL.read_only <> 0
        OR @@GLOBAL.super_read_only <> 0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES', @@SESSION.sql_mode) = 0
            AND FIND_IN_SET('STRICT_ALL_TABLES', @@SESSION.sql_mode) = 0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified identity server preflight failed';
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
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified identity evidence preflight failed';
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
    -- This is a necessary ordering check, not proof of an approved initial plan.
    SELECT COUNT(*) INTO v_count FROM unified_auth_publication_bootstrap;
    IF v_count < 2 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'reconcile initial plan before identity migration';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND LOWER(TABLE_NAME) IN
            ('unified_auth_identity_schema_run', 'unified_auth_identity_creation');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity namespace exists; reconcile before retry';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLE_CONSTRAINTS
        WHERE CONSTRAINT_SCHEMA = DATABASE()
          AND (LEFT(LOWER(CONSTRAINT_NAME), 27) = 'ck_unified_identity_create_'
            OR LEFT(LOWER(CONSTRAINT_NAME), 27) = 'fk_unified_identity_create_'
            OR LEFT(LOWER(CONSTRAINT_NAME), 27) = 'ck_unified_identity_schema_');
    IF v_count <> 0 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity constraint namespace exists';
    END IF;

    CREATE TABLE unified_auth_identity_schema_run (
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
        CONSTRAINT ck_unified_identity_schema_state CHECK (
            (run_state = 'STARTED' AND finished_at IS NULL)
            OR (run_state = 'APPLIED' AND finished_at IS NOT NULL)
        )
    ) ENGINE=InnoDB;
    INSERT INTO unified_auth_identity_schema_run
        (run_id, server_uuid, database_name, artifact_sha256, base_artifact_sha256,
         approval_ref, backup_ref, recovery_ref, run_state, started_at, finished_at)
    VALUES (@unified_run_id, @@server_uuid, DATABASE(), UNHEX(@unified_artifact_sha256),
        UNHEX(@unified_base_artifact_sha256), @unified_approval_ref, @unified_backup_ref,
        @unified_recovery_ref, 'STARTED', UNIX_TIMESTAMP(), NULL);

    -- One operation is both the creation receipt and its durable audit. The
    -- source rows and this record must be inserted in the same transaction.
    -- No secret, password, verifier, bearer token or permission is stored here.
    CREATE TABLE unified_auth_identity_creation (
        operation_id BINARY(16) NOT NULL,
        tenant_id BINARY(16) NOT NULL,
        actor_user_id BINARY(16) NOT NULL,
        actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL,
        actor_session_id BINARY(16) NOT NULL,
        created_user_id BINARY(16) NOT NULL,
        created_identity_card_id BINARY(16) NOT NULL,
        created_credential_id BINARY(16) NOT NULL,
        request_digest BINARY(32) NOT NULL,
        decision_digest BINARY(32) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (operation_id),
        UNIQUE KEY uq_unified_identity_creation_user (created_user_id),
        UNIQUE KEY uq_unified_identity_creation_card (created_identity_card_id),
        UNIQUE KEY uq_unified_identity_creation_credential (created_credential_id),
        KEY ix_unified_identity_creation_tenant (tenant_id, created_at),
        CONSTRAINT ck_unified_identity_create_request CHECK (request_digest <> REPEAT(CHAR(0), 32)),
        CONSTRAINT ck_unified_identity_create_decision CHECK (decision_digest <> REPEAT(CHAR(0), 32)),
        CONSTRAINT ck_unified_identity_create_time CHECK (created_at > 0),
        CONSTRAINT fk_unified_identity_create_actor_identity FOREIGN KEY (actor_identity_card_id, actor_user_id)
            REFERENCES unified_auth_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_actor_card FOREIGN KEY (actor_user_card_id, actor_user_id, tenant_id)
            REFERENCES unified_auth_user_card (user_card_id, user_id, tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_actor_session FOREIGN KEY (actor_session_id)
            REFERENCES unified_auth_session (session_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_identity FOREIGN KEY (created_identity_card_id, created_user_id)
            REFERENCES unified_auth_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_credential FOREIGN KEY (created_credential_id, created_user_id)
            REFERENCES unified_auth_credential (credential_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

    UPDATE unified_auth_identity_schema_run SET run_state = 'APPLIED', finished_at = UNIX_TIMESTAMP()
        WHERE run_id = @unified_run_id AND run_state = 'STARTED';
    IF ROW_COUNT() <> 1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'unified identity marker conflict';
    END IF;
    DO RELEASE_LOCK(v_lock_name);
    SET v_lock_status = 0;
END$$
DELIMITER ;
CALL unified_identity_migrate_20261208000002();
DROP PROCEDURE unified_identity_migrate_20261208000002;
