-- 应急调度响应（演示域）三表：公共事故、升降级策略、调度配置。
-- memory—v1 §3.1 业务服务拥有业务对象：事故/策略/配置是应急域的业务事实，
-- 不是授权事实，不入共享根九表候选；授权仍唯一经 PolicyEngine.evaluate()。
-- 复核动作 = T2 变更类请求：审计必留、append-only、参数化 SQL（§4.14）。
-- Apply only through the explicit migration job after preflight.
-- Interrupted execution is reentrant; existing tables must pass exact contracts.

SET @astral_db = DATABASE();

SET @astral_table = (
    SELECT COUNT(*) FROM information_schema.TABLES
    WHERE TABLE_SCHEMA = @astral_db
      AND TABLE_NAME = 'emergency_incident'
);
SET @astral_sql = IF(
    @astral_table = 0,
    'CREATE TABLE emergency_incident (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        incident_code VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        title VARCHAR(255) NOT NULL,
        incident_level VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        impact_label VARCHAR(64) NOT NULL DEFAULT '''',
        started_at BIGINT NOT NULL,
        duration_label VARCHAR(32) NOT NULL DEFAULT '''',
        affected_sessions BIGINT NOT NULL DEFAULT 0,
        response_level VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        agent_note VARCHAR(255) NOT NULL DEFAULT '''',
        status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT ''ACTIVE'',
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL,
        UNIQUE KEY uq_emergency_incident_code (incident_code),
        KEY idx_emergency_incident_status (status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4',
    'SELECT 1'
);
PREPARE astral_stmt FROM @astral_sql;
EXECUTE astral_stmt;
DEALLOCATE PREPARE astral_stmt;

SET @astral_table = (
    SELECT COUNT(*) FROM information_schema.TABLES
    WHERE TABLE_SCHEMA = @astral_db
      AND TABLE_NAME = 'emergency_policy'
);
SET @astral_sql = IF(
    @astral_table = 0,
    'CREATE TABLE emergency_policy (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        policy_key VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        agent_action VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        target_level VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        trigger_basis VARCHAR(255) NOT NULL DEFAULT '''',
        incident_code VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
        review_status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT ''PENDING'',
        reviewed_by BIGINT NULL,
        reviewed_at BIGINT NULL,
        review_note VARCHAR(1024) NOT NULL DEFAULT '''',
        changed_at BIGINT NOT NULL,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL,
        UNIQUE KEY uq_emergency_policy_key (policy_key),
        KEY idx_emergency_policy_review (review_status),
        KEY idx_emergency_policy_incident (incident_code)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4',
    'SELECT 1'
);
PREPARE astral_stmt FROM @astral_sql;
EXECUTE astral_stmt;
DEALLOCATE PREPARE astral_stmt;

SET @astral_table = (
    SELECT COUNT(*) FROM information_schema.TABLES
    WHERE TABLE_SCHEMA = @astral_db
      AND TABLE_NAME = 'emergency_dispatch_config'
);
SET @astral_sql = IF(
    @astral_table = 0,
    'CREATE TABLE emergency_dispatch_config (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        config_version INT UNSIGNED NOT NULL DEFAULT 1,
        level_mapping JSON NOT NULL,
        duration_threshold_min INT UNSIGNED NOT NULL DEFAULT 10,
        deny_rate_threshold_pct INT UNSIGNED NOT NULL DEFAULT 12,
        converge_threshold_pct INT UNSIGNED NOT NULL DEFAULT 40,
        cooldown_minutes INT UNSIGNED NOT NULL DEFAULT 15,
        review_first_rise TINYINT(1) NOT NULL DEFAULT 1,
        review_double_confirm TINYINT(1) NOT NULL DEFAULT 1,
        review_auto_demote TINYINT(1) NOT NULL DEFAULT 0,
        review_timeout_action VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT ''KEEP_CURRENT'',
        published_by BIGINT NULL,
        published_at BIGINT NULL,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL,
        UNIQUE KEY uq_emergency_config_version (config_version)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4',
    'SELECT 1'
);
PREPARE astral_stmt FROM @astral_sql;
EXECUTE astral_stmt;
DEALLOCATE PREPARE astral_stmt;
