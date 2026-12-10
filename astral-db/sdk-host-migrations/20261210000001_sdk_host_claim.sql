-- UNVALIDATED DRAFT. Never run automatically. One empty namespace per app.
-- Before applying: approve target/run, drain and fence all writers and DDL,
-- take a verified backup and prepare recovery. MySQL DDL is not transactional.
-- Required session variables: @sdk_expected_database, @sdk_expected_server_uuid,
-- @sdk_run_id, @sdk_app_id, @sdk_artifact_sha256, @sdk_approval_ref,
-- @sdk_backup_ref, @sdk_recovery_ref. A partial run requires reconciliation.
SELECT IF(COALESCE(DATABASE() IS NOT NULL
    AND CAST(DATABASE() AS BINARY)=CAST(@sdk_expected_database AS BINARY)
    AND CAST(@@server_uuid AS BINARY)=CAST(@sdk_expected_server_uuid AS BINARY),0),
    1, JSON_EXTRACT('sdk host claim target mismatch','$')) AS target_preflight;

SET SESSION lock_wait_timeout=15;
SET SESSION autocommit=1;
DELIMITER $$
CREATE PROCEDURE sdk_host_claim_migrate_20261210000001()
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
    IF DATABASE() IS NULL OR @sdk_expected_database IS NULL OR @sdk_expected_server_uuid IS NULL
        OR CAST(DATABASE() AS BINARY)<>CAST(@sdk_expected_database AS BINARY)
        OR CAST(@@server_uuid AS BINARY)<>CAST(@sdk_expected_server_uuid AS BINARY)
        OR VERSION() NOT LIKE '8.0.%' OR VERSION() LIKE '%MariaDB%'
        OR CAST(SUBSTRING_INDEX(SUBSTRING_INDEX(VERSION(),'.',3),'.',-1) AS UNSIGNED)<16
        OR @@GLOBAL.read_only<>0 OR @@GLOBAL.super_read_only<>0
        OR (FIND_IN_SET('STRICT_TRANS_TABLES',@@SESSION.sql_mode)=0
            AND FIND_IN_SET('STRICT_ALL_TABLES',@@SESSION.sql_mode)=0) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk host claim target unavailable';
    END IF;
    IF @sdk_run_id IS NULL OR NOT REGEXP_LIKE(@sdk_run_id,'^[a-z0-9][a-z0-9_-]{7,63}$','c')
        OR @sdk_app_id IS NULL OR NOT REGEXP_LIKE(@sdk_app_id,'^[a-z][a-z0-9_-]{0,63}$','c')
        OR @sdk_artifact_sha256 IS NULL OR NOT REGEXP_LIKE(@sdk_artifact_sha256,'^[0-9a-f]{64}$','c')
        OR @sdk_approval_ref IS NULL OR OCTET_LENGTH(@sdk_approval_ref) NOT BETWEEN 8 AND 512
        OR @sdk_backup_ref IS NULL OR OCTET_LENGTH(@sdk_backup_ref) NOT BETWEEN 8 AND 512
        OR @sdk_recovery_ref IS NULL OR OCTET_LENGTH(@sdk_recovery_ref) NOT BETWEEN 8 AND 512 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk host claim evidence missing';
    END IF;
    SET v_lock_name=CONCAT('sdk-host-claim-',LEFT(SHA2(DATABASE(),256),32));
    SET v_locked=GET_LOCK(v_lock_name,0);
    IF v_locked IS NULL OR v_locked<>1 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk host claim migration locked';
    END IF;
    SELECT COUNT(*) INTO v_count FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
        AND LOWER(TABLE_NAME) IN ('sdk_host_claim_control','sdk_host_claim');
    IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='sdk host claim namespace exists'; END IF;

    CREATE TABLE sdk_host_claim_control (
        singleton_id TINYINT UNSIGNED NOT NULL,
        app_id VARBINARY(64) NOT NULL,
        server_uuid VARBINARY(64) NOT NULL,
        database_name VARBINARY(64) NOT NULL,
        artifact_sha256 BINARY(32) NOT NULL,
        run_id VARBINARY(64) NOT NULL,
        approval_ref VARBINARY(512) NOT NULL,
        backup_ref VARBINARY(512) NOT NULL,
        recovery_ref VARBINARY(512) NOT NULL,
        claim_count INT UNSIGNED NOT NULL,
        PRIMARY KEY(singleton_id)
    ) ENGINE=InnoDB;
    CREATE TABLE sdk_host_claim (
        operation_id VARBINARY(64) NOT NULL,
        operation_digest BINARY(32) NOT NULL,
        request_digest BINARY(32) NOT NULL,
        recorded_at BIGINT NOT NULL,
        PRIMARY KEY(operation_id)
    ) ENGINE=InnoDB;
    INSERT INTO sdk_host_claim_control
        (singleton_id,app_id,server_uuid,database_name,artifact_sha256,run_id,
         approval_ref,backup_ref,recovery_ref,claim_count)
    VALUES (1,@sdk_app_id,@@server_uuid,DATABASE(),UNHEX(@sdk_artifact_sha256),@sdk_run_id,
        @sdk_approval_ref,@sdk_backup_ref,@sdk_recovery_ref,0);
    DO RELEASE_LOCK(v_lock_name);
    SET v_locked=0;
END$$
CALL sdk_host_claim_migrate_20261210000001()$$
DROP PROCEDURE sdk_host_claim_migrate_20261210000001$$
DELIMITER ;
