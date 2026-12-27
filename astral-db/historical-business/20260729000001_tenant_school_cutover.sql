CREATE TABLE IF NOT EXISTS school_tenant_migration (
    school_id BIGINT NOT NULL,
    tenant_id BIGINT NOT NULL,
    tenant_code VARCHAR(64) NOT NULL,
    migration_status VARCHAR(32) NOT NULL DEFAULT 'MIGRATED',
    migrated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    verified_at DATETIME NULL,
    rollback_note VARCHAR(512) NULL,
    PRIMARY KEY (school_id),
    UNIQUE KEY uk_school_tenant_migration_tenant (tenant_id),
    UNIQUE KEY uk_school_tenant_migration_code (tenant_code),
    KEY idx_school_tenant_migration_status (migration_status),
    CONSTRAINT fk_school_tenant_migration_school
        FOREIGN KEY (school_id) REFERENCES schools (id) ON DELETE RESTRICT,
    CONSTRAINT fk_school_tenant_migration_tenant
        FOREIGN KEY (tenant_id) REFERENCES tenant (tenant_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Schools to tenants migration audit mapping';

ALTER TABLE school_members
    ADD COLUMN IF NOT EXISTS tenant_id BIGINT NULL AFTER school_id;
ALTER TABLE user_profiles
    ADD COLUMN IF NOT EXISTS tenant_id BIGINT NULL AFTER school_id;
ALTER TABLE leaderboards
    ADD COLUMN IF NOT EXISTS tenant_id BIGINT NULL AFTER school_id;

SET @db = DATABASE();
SET @idx = (
    SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'school_members'
      AND INDEX_NAME = 'idx_school_members_tenant'
);
SET @sql = IF(@idx = 0,
    'ALTER TABLE school_members ADD KEY idx_school_members_tenant (tenant_id)',
    'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @idx = (
    SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'user_profiles'
      AND INDEX_NAME = 'idx_user_profiles_tenant'
);
SET @sql = IF(@idx = 0,
    'ALTER TABLE user_profiles ADD KEY idx_user_profiles_tenant (tenant_id)',
    'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @idx = (
    SELECT COUNT(*) FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = @db AND TABLE_NAME = 'leaderboards'
      AND INDEX_NAME = 'idx_leaderboards_tenant'
);
SET @sql = IF(@idx = 0,
    'ALTER TABLE leaderboards ADD KEY idx_leaderboards_tenant (tenant_id)',
    'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
