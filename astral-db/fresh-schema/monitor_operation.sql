-- One row per authorized read or committed operation, including notification test intent.
CREATE TABLE monitor_operation (
    operation_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    actor_user_id BINARY(16) NOT NULL,
    actor_card_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    resource_type VARBINARY(64) NOT NULL,
    action_code VARBINARY(64) NOT NULL,
    route_path VARBINARY(512) NOT NULL,
    request_digest BINARY(32) NOT NULL,
    output_digest BINARY(32) NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (tenant_id,operation_id),
    KEY monitor_actor_time (tenant_id,actor_user_id,created_at)
) ENGINE=InnoDB;

-- A tenant-scoped symmetric separation-of-duties pair. It never creates a grant.
CREATE TABLE monitor_separation (
    tenant_id BINARY(16) NOT NULL,
    resource_a VARBINARY(64) NOT NULL,
    action_a VARBINARY(64) NOT NULL,
    resource_b VARBINARY(64) NOT NULL,
    action_b VARBINARY(64) NOT NULL,
    PRIMARY KEY (tenant_id,resource_a,action_a,resource_b,action_b),
    CONSTRAINT ck_monitor_distinct CHECK (resource_a <> resource_b OR action_a <> action_b)
) ENGINE=InnoDB;
