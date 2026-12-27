-- Canonical one-shot schema for a new unified authorization database.
-- Creates current tables only; it does not copy data or install initial users,
-- grants, registry values, or cluster membership. Those are separate governed
-- bootstrap actions. There is no schema-version table in this fresh profile.

-- DarkStar d42be17, memory-v1. These nine definitions are the shared core.
CREATE TABLE memory_user (
    user_id BINARY(16) NOT NULL,
    PRIMARY KEY (user_id)
) ENGINE=InnoDB;

CREATE TABLE memory_identity_card (
    identity_card_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    PRIMARY KEY (identity_card_id),
    UNIQUE KEY uq_memory_identity_card_user (user_id),
    CONSTRAINT fk_memory_identity_card_user
        FOREIGN KEY (user_id) REFERENCES memory_user (user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_tenant (
    tenant_id BINARY(16) NOT NULL,
    parent_tenant_id BINARY(16) NULL,
    PRIMARY KEY (tenant_id),
    KEY ix_memory_tenant_parent (parent_tenant_id),
    CONSTRAINT ck_memory_tenant_not_self_parent
        CHECK (parent_tenant_id IS NULL OR parent_tenant_id <> tenant_id),
    CONSTRAINT fk_memory_tenant_parent
        FOREIGN KEY (parent_tenant_id) REFERENCES memory_tenant (tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_user_card (
    user_card_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'ACTIVE',
    PRIMARY KEY (user_card_id),
    KEY ix_memory_user_card_user (user_id),
    KEY ix_memory_user_card_tenant (tenant_id),
    CONSTRAINT ck_memory_user_card_status CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT fk_memory_user_card_user
        FOREIGN KEY (user_id) REFERENCES memory_user (user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_memory_user_card_tenant
        FOREIGN KEY (tenant_id) REFERENCES memory_tenant (tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_rule_set (
    rule_set_id BINARY(16) NOT NULL,
    owner_tenant_id BINARY(16) NOT NULL,
    current_version_bytes VARBINARY(255) NOT NULL,
    status VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'ACTIVE',
    PRIMARY KEY (rule_set_id),
    KEY ix_memory_rule_set_owner (owner_tenant_id),
    CONSTRAINT ck_memory_rule_set_status CHECK (status IN ('ACTIVE', 'RETIRED')),
    CONSTRAINT fk_memory_rule_set_owner
        FOREIGN KEY (owner_tenant_id) REFERENCES memory_tenant (tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_rule_set_version (
    rule_set_id BINARY(16) NOT NULL,
    version_bytes VARBINARY(255) NOT NULL,
    content_bytes LONGBLOB NOT NULL,
    timestamp_bytes VARBINARY(255) NOT NULL,
    hash_input_bytes LONGBLOB NOT NULL,
    hash_bytes VARBINARY(255) NOT NULL,
    PRIMARY KEY (rule_set_id, version_bytes),
    CONSTRAINT fk_memory_rule_set_version_owner
        FOREIGN KEY (rule_set_id) REFERENCES memory_rule_set (rule_set_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_card_rule_set_binding (
    binding_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    binding_layer VARCHAR(7) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    valid_from BIGINT NULL,
    valid_until BIGINT NULL,
    owner_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NULL,
    tenant_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NULL,
    removed_at BIGINT NULL,
    removed_by VARBINARY(16) NULL,
    active_user_card_id BINARY(16) GENERATED ALWAYS AS (CASE WHEN removed_at IS NULL THEN user_card_id ELSE NULL END) STORED,
    active_rule_set_id BINARY(16) GENERATED ALWAYS AS (CASE WHEN removed_at IS NULL THEN rule_set_id ELSE NULL END) STORED,
    overlay_guard BINARY(16) GENERATED ALWAYS AS (CASE WHEN removed_at IS NULL AND binding_layer = 'OVERLAY' THEN user_card_id ELSE NULL END) STORED,
    PRIMARY KEY (binding_id),
    UNIQUE KEY uq_binding_card_ruleset_active (active_user_card_id, active_rule_set_id),
    UNIQUE KEY uq_binding_one_overlay_active (overlay_guard),
    UNIQUE KEY uq_memory_binding_rule_set (binding_id, rule_set_id),
    KEY ix_memory_binding_card (user_card_id),
    KEY ix_memory_binding_rule_set (rule_set_id),
    CONSTRAINT ck_memory_binding_layer CHECK (binding_layer IN ('BASE', 'OVERLAY')),
    CONSTRAINT fk_memory_binding_card
        FOREIGN KEY (user_card_id) REFERENCES memory_user_card (user_card_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_memory_binding_rule_set
        FOREIGN KEY (rule_set_id) REFERENCES memory_rule_set (rule_set_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_binding_confirmation (
    confirmation_id BINARY(16) NOT NULL,
    binding_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    version_bytes VARBINARY(255) NOT NULL,
    confirmer_user_id BINARY(16) NOT NULL,
    scope_bytes LONGBLOB NOT NULL,
    operation_id VARBINARY(255) NOT NULL,
    confirmed_at_bytes VARBINARY(255) NOT NULL,
    revoked_at BIGINT NULL,
    revoked_by VARBINARY(16) NULL,
    PRIMARY KEY (confirmation_id),
    KEY ix_memory_binding_confirmation_binding (binding_id, rule_set_id),
    KEY ix_memory_binding_confirmation_version (rule_set_id, version_bytes),
    KEY ix_memory_binding_confirmation_confirmer (confirmer_user_id),
    KEY ix_memory_binding_confirmation_operation (operation_id),
    CONSTRAINT fk_memory_binding_confirmation_binding
        FOREIGN KEY (binding_id, rule_set_id)
        REFERENCES memory_card_rule_set_binding (binding_id, rule_set_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_memory_binding_confirmation_version
        FOREIGN KEY (rule_set_id, version_bytes)
        REFERENCES memory_rule_set_version (rule_set_id, version_bytes)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_memory_binding_confirmation_user
        FOREIGN KEY (confirmer_user_id) REFERENCES memory_user (user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE memory_rule_set_change_confirmation (
    confirmation_id BINARY(16) NOT NULL,
    rule_set_id BINARY(16) NOT NULL,
    version_bytes VARBINARY(255) NOT NULL,
    confirmer_user_id BINARY(16) NOT NULL,
    affected_scope_bytes LONGBLOB NOT NULL,
    operation_id VARBINARY(255) NOT NULL,
    confirmed_at_bytes VARBINARY(255) NOT NULL,
    revoked_at BIGINT NULL,
    revoked_by VARBINARY(16) NULL,
    PRIMARY KEY (confirmation_id),
    KEY ix_memory_change_confirmation_version (rule_set_id, version_bytes),
    KEY ix_memory_change_confirmation_confirmer (confirmer_user_id),
    KEY ix_memory_change_confirmation_operation (operation_id),
    CONSTRAINT fk_memory_change_confirmation_version
        FOREIGN KEY (rule_set_id, version_bytes)
        REFERENCES memory_rule_set_version (rule_set_id, version_bytes)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_memory_change_confirmation_user
        FOREIGN KEY (confirmer_user_id) REFERENCES memory_user (user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Distributed profile for the empty core. No copies or compatibility views.
ALTER TABLE memory_user
    ADD COLUMN user_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    ADD CONSTRAINT ck_unified_user_state CHECK (user_state IN ('ACTIVE', 'DISABLED'));

ALTER TABLE memory_identity_card
    ADD COLUMN generation BIGINT UNSIGNED NOT NULL,
    ADD COLUMN identity_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    ADD COLUMN valid_from BIGINT NULL,
    ADD COLUMN valid_until BIGINT NULL,
    ADD UNIQUE KEY uq_unified_identity_card_owner (identity_card_id, user_id),
    ADD CONSTRAINT ck_unified_identity_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    ADD CONSTRAINT ck_unified_identity_state CHECK (identity_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    ADD CONSTRAINT ck_unified_identity_window CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until);

ALTER TABLE memory_tenant
    ADD COLUMN tenant_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    ADD CONSTRAINT ck_unified_tenant_state CHECK (tenant_state IN ('ACTIVE', 'DISABLED'));

ALTER TABLE memory_user_card
    ALTER COLUMN status DROP DEFAULT,
    DROP CHECK ck_memory_user_card_status,
    ADD COLUMN binding_set_generation BIGINT UNSIGNED NOT NULL,
    ADD COLUMN valid_from BIGINT NULL,
    ADD COLUMN valid_until BIGINT NULL,
    ADD UNIQUE KEY uq_unified_user_card_owner (user_card_id, user_id, tenant_id),
    ADD CONSTRAINT ck_unified_user_card_state CHECK (status IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    ADD CONSTRAINT ck_unified_card_binding_generation CHECK (binding_set_generation > 0 AND binding_set_generation < 18446744073709551615),
    ADD CONSTRAINT ck_unified_user_card_window
        CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until);

ALTER TABLE memory_rule_set
    ALTER COLUMN status DROP DEFAULT,
    ADD COLUMN generation BIGINT UNSIGNED NOT NULL,
    ADD CONSTRAINT ck_unified_rule_set_current_version CHECK (OCTET_LENGTH(current_version_bytes) > 0),
    ADD CONSTRAINT ck_unified_ruleset_generation CHECK (generation > 0 AND generation < 18446744073709551615);

ALTER TABLE memory_rule_set_version
    MODIFY hash_bytes VARBINARY(32) NOT NULL,
    ADD CONSTRAINT ck_unified_rule_version_nonempty CHECK (OCTET_LENGTH(version_bytes) > 0),
    ADD CONSTRAINT ck_unified_rule_content_size
        CHECK (OCTET_LENGTH(content_bytes) > 0 AND OCTET_LENGTH(content_bytes) <= 16777216),
    ADD CONSTRAINT ck_unified_rule_timestamp_nonempty CHECK (OCTET_LENGTH(timestamp_bytes) > 0),
    ADD CONSTRAINT ck_unified_rule_hash_input_nonempty CHECK (OCTET_LENGTH(hash_input_bytes) > 0),
    ADD CONSTRAINT ck_unified_rule_hash_length CHECK (OCTET_LENGTH(hash_bytes) = 32);

ALTER TABLE memory_card_rule_set_binding
    MODIFY owner_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    MODIFY tenant_scope VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    MODIFY removed_by BINARY(16) NULL,
    ADD KEY ix_unified_binding_card (user_card_id, removed_at, removed_by, binding_id),
    ADD CONSTRAINT ck_unified_binding_window
        CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until),
    ADD CONSTRAINT ck_unified_binding_owner_scope CHECK (owner_scope IN ('SELF', 'ALL')),
    ADD CONSTRAINT ck_unified_binding_tenant_scope CHECK (tenant_scope IN ('SELF', 'SELF_AND_DESCENDANTS')),
    ADD CONSTRAINT ck_unified_binding_removal
        CHECK ((removed_at IS NULL AND removed_by IS NULL) OR
               (removed_at IS NOT NULL AND removed_at > 0 AND removed_by IS NOT NULL
                AND removed_by <> X'00000000000000000000000000000000')),
    ADD CONSTRAINT fk_unified_binding_removed_by FOREIGN KEY (removed_by)
        REFERENCES memory_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;

ALTER TABLE memory_binding_confirmation
    MODIFY revoked_by BINARY(16) NULL,
    ADD COLUMN active_binding_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN revoked_at IS NULL THEN binding_id ELSE NULL END) STORED,
    ADD UNIQUE KEY uq_unified_binding_confirmation_active (active_binding_id),
    ADD CONSTRAINT ck_unified_binding_confirmation_scope CHECK (OCTET_LENGTH(scope_bytes) > 0),
    ADD CONSTRAINT ck_unified_binding_confirmation_operation CHECK (OCTET_LENGTH(operation_id) > 0),
    ADD CONSTRAINT ck_unified_binding_confirmation_time CHECK (OCTET_LENGTH(confirmed_at_bytes) > 0),
    ADD CONSTRAINT ck_unified_binding_confirmation_revocation
        CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR
               (revoked_at IS NOT NULL AND revoked_at > 0 AND revoked_by IS NOT NULL
                AND revoked_by <> X'00000000000000000000000000000000')),
    ADD CONSTRAINT fk_unified_binding_confirmation_revoker FOREIGN KEY (revoked_by)
        REFERENCES memory_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;

ALTER TABLE memory_rule_set_change_confirmation
    MODIFY revoked_by BINARY(16) NULL,
    ADD CONSTRAINT ck_unified_change_confirmation_scope CHECK (OCTET_LENGTH(affected_scope_bytes) > 0),
    ADD CONSTRAINT ck_unified_change_confirmation_operation CHECK (OCTET_LENGTH(operation_id) > 0),
    ADD CONSTRAINT ck_unified_change_confirmation_time CHECK (OCTET_LENGTH(confirmed_at_bytes) > 0),
    ADD CONSTRAINT ck_unified_change_confirmation_revocation
        CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR
               (revoked_at IS NOT NULL AND revoked_at > 0 AND revoked_by IS NOT NULL
                AND revoked_by <> X'00000000000000000000000000000000')),
    ADD CONSTRAINT fk_unified_change_confirmation_revoker FOREIGN KEY (revoked_by)
        REFERENCES memory_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT;

-- Additional durable services and distributed coordination.
CREATE TABLE unified_auth_credential (
    credential_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    login_name VARBINARY(255) NOT NULL,
    password_hash VARBINARY(1024) NOT NULL,
    credential_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    mfa_required BOOLEAN NOT NULL,
    PRIMARY KEY (credential_id),
    UNIQUE KEY uq_unified_credential_owner (credential_id, user_id),
    UNIQUE KEY uq_unified_credential_login (login_name),
    CONSTRAINT ck_unified_credential_name CHECK (OCTET_LENGTH(login_name) > 0),
    CONSTRAINT ck_unified_credential_hash CHECK (OCTET_LENGTH(password_hash) > 0),
    CONSTRAINT ck_unified_credential_state CHECK (credential_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    CONSTRAINT ck_unified_credential_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_credential_mfa CHECK (mfa_required IN (0, 1)),
    CONSTRAINT fk_unified_credential_user FOREIGN KEY (user_id)
        REFERENCES memory_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_family (
    family_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    family_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (family_id),
    UNIQUE KEY uq_unified_family_owner (family_id, user_id),
    CONSTRAINT ck_unified_family_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_family_state CHECK (family_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_family_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_family_user FOREIGN KEY (user_id)
        REFERENCES memory_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session (
    session_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    session_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (session_id),
    UNIQUE KEY uq_unified_session_family (session_id, family_id),
    KEY ix_unified_session_family_lookup (family_id, session_id),
    CONSTRAINT ck_unified_session_version CHECK (session_version > 0 AND session_version < 18446744073709551615),
    CONSTRAINT ck_unified_session_credential_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
    CONSTRAINT ck_unified_session_epoch CHECK (session_epoch > 0 AND session_epoch < 18446744073709551615),
    CONSTRAINT ck_unified_session_state CHECK (session_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_session_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_session_identity FOREIGN KEY (identity_card_id, user_id)
        REFERENCES memory_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_user_card FOREIGN KEY (user_card_id, user_id, tenant_id)
        REFERENCES memory_user_card (user_card_id, user_id, tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_family FOREIGN KEY (family_id, user_id)
        REFERENCES unified_auth_session_family (family_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_unified_session_credential FOREIGN KEY (credential_id, user_id)
        REFERENCES unified_auth_credential (credential_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_access_token (
    token_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    token_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_unified_access_digest (token_digest),
    KEY ix_unified_access_token_session (session_id, family_id),
    CONSTRAINT ck_unified_access_token_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_access_token_state CHECK (token_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_access_token_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_access_token_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_refresh_token (
    token_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    token_digest BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    token_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    expires_at BIGINT NOT NULL,
    active_session_id BINARY(16) GENERATED ALWAYS AS
        (CASE WHEN token_state = 'ACTIVE' THEN session_id ELSE NULL END) STORED,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_unified_refresh_active_session (active_session_id),
    UNIQUE KEY uq_unified_refresh_digest (token_digest),
    KEY ix_unified_refresh_session (session_id, family_id),
    CONSTRAINT ck_unified_refresh_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_unified_refresh_state CHECK (token_state IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_unified_refresh_expiry CHECK (expires_at > 0),
    CONSTRAINT fk_unified_refresh_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_issue (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    access_token_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    issued_at BIGINT NOT NULL,
    access_expires_at BIGINT NOT NULL,
    refresh_expires_at BIGINT NOT NULL,
    access_digest BINARY(32) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_issue_session (session_id),
    UNIQUE KEY uq_unified_issue_access (access_token_id),
    UNIQUE KEY uq_unified_issue_refresh (refresh_token_id),
    CONSTRAINT ck_unified_issue_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
    CONSTRAINT ck_unified_issue_time CHECK (issued_at > 0 AND access_expires_at > issued_at AND refresh_expires_at > issued_at),
    CONSTRAINT fk_unified_issue_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_logout (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    revoked_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_logout_session (session_id),
    CONSTRAINT ck_unified_logout_time CHECK (revoked_at > 0),
    CONSTRAINT fk_unified_logout_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_refresh (
    operation_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    user_card_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    previous_refresh_digest BINARY(32) NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    access_token_id BINARY(16) NOT NULL,
    refresh_token_id BINARY(16) NOT NULL,
    refresh_generation BIGINT UNSIGNED NOT NULL,
    issued_at BIGINT NOT NULL,
    access_expires_at BIGINT NOT NULL,
    refresh_expires_at BIGINT NOT NULL,
    access_digest BINARY(32) NOT NULL,
    refresh_digest BINARY(32) NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_refresh_previous (previous_refresh_token_id),
    UNIQUE KEY uq_unified_refresh_version (session_id, session_version),
    UNIQUE KEY uq_unified_refresh_access (access_token_id),
    UNIQUE KEY uq_unified_refresh_new (refresh_token_id),
    CONSTRAINT ck_unified_refresh_generations CHECK (
        credential_generation > 0 AND credential_generation < 18446744073709551615
        AND session_version > 1 AND session_version < 18446744073709551615
        AND session_epoch > 1 AND session_epoch < 18446744073709551615
        AND refresh_generation > 1 AND refresh_generation < 18446744073709551615
    ),
    CONSTRAINT ck_unified_refresh_time CHECK (issued_at > 0 AND access_expires_at > issued_at AND refresh_expires_at > issued_at),
    CONSTRAINT fk_unified_refresh_rotation_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_rotation (
    operation_id BINARY(16) NOT NULL,
    rotation_kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    session_id BINARY(16) NOT NULL,
    family_id BINARY(16) NOT NULL,
    user_id BINARY(16) NOT NULL,
    identity_card_id BINARY(16) NOT NULL,
    previous_user_card_id BINARY(16) NOT NULL,
    previous_tenant_id BINARY(16) NOT NULL,
    target_user_card_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    new_access_token_id BINARY(16) NULL,
    new_refresh_token_id BINARY(16) NULL,
    previous_session_version BIGINT UNSIGNED NOT NULL,
    session_version BIGINT UNSIGNED NOT NULL,
    previous_session_epoch BIGINT UNSIGNED NOT NULL,
    session_epoch BIGINT UNSIGNED NOT NULL,
    switch_digest BINARY(32) NOT NULL,
    intent_digest BINARY(32) NOT NULL,
    wire_sha256 BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_rotation_session_version (session_id, session_version),
    CONSTRAINT ck_unified_rotation_kind CHECK (rotation_kind IN ('SWITCH', 'REFRESH', 'LOGOUT')),
    CONSTRAINT ck_unified_rotation_tokens CHECK (
        (rotation_kind IN ('SWITCH', 'REFRESH')
            AND new_access_token_id IS NOT NULL AND new_refresh_token_id IS NOT NULL)
        OR (rotation_kind = 'LOGOUT'
            AND new_access_token_id IS NULL AND new_refresh_token_id IS NULL)
    ),
    CONSTRAINT ck_unified_rotation_versions CHECK (
        previous_session_version > 0 AND session_version = previous_session_version + 1
        AND previous_session_epoch > 0 AND session_epoch = previous_session_epoch + 1
        AND session_version < 18446744073709551615 AND session_epoch < 18446744073709551615
    ),
    CONSTRAINT ck_unified_rotation_time CHECK (committed_at > 0),
    CONSTRAINT fk_unified_rotation_session FOREIGN KEY (session_id, family_id)
        REFERENCES unified_auth_session (session_id, family_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_rotation_outbox (
    message_id BINARY(16) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    wire_envelope VARBINARY(4096) NOT NULL,
    wire_sha256 BINARY(32) NOT NULL,
    delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_until BIGINT NULL,
    attempt_count INT UNSIGNED NOT NULL,
    available_at BIGINT NOT NULL,
    PRIMARY KEY (message_id),
    UNIQUE KEY uq_unified_rotation_outbox_operation (operation_id),
    KEY ix_unified_rotation_outbox_pending (delivery_state, available_at, message_id),
    CONSTRAINT ck_unified_rotation_outbox_state
        CHECK (delivery_state IN ('PENDING', 'LEASED', 'SENDING', 'DELIVERED', 'IN_DOUBT', 'QUARANTINED')),
    CONSTRAINT ck_unified_rotation_outbox_wire CHECK (OCTET_LENGTH(wire_envelope) > 0),
    CONSTRAINT ck_unified_rotation_outbox_lease CHECK (
        (delivery_state IN ('LEASED', 'SENDING') AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (delivery_state NOT IN ('LEASED', 'SENDING') AND lease_owner IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT ck_unified_rotation_outbox_claim CHECK (
        (lease_generation = 0 AND attempt_count = 0 AND lease_token IS NULL)
        OR (lease_generation > 0 AND lease_generation = attempt_count AND lease_token IS NOT NULL)
    ),
    CONSTRAINT fk_unified_rotation_outbox_operation FOREIGN KEY (operation_id)
        REFERENCES unified_auth_session_rotation (operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_fence_inbox (
    node_region VARBINARY(64) NOT NULL,
    node_id VARBINARY(128) NOT NULL,
    message_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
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
    KEY ix_unified_fence_inbox_recovery (node_region,node_id,receipt_state,lease_until),
    CONSTRAINT ck_unified_fence_inbox_state
        CHECK (receipt_state IN ('PENDING','PROCESSING','APPLIED','QUARANTINED')),
    CONSTRAINT ck_unified_fence_inbox_lease CHECK (
        (receipt_state = 'PROCESSING' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (receipt_state <> 'PROCESSING' AND lease_owner IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_generation CHECK (
        (lease_generation = 0 AND attempt_count = 0 AND lease_token IS NULL)
        OR (lease_generation > 0 AND lease_generation = attempt_count AND lease_token IS NOT NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_applied CHECK (
        (receipt_state = 'APPLIED' AND applied_at IS NOT NULL)
        OR (receipt_state <> 'APPLIED' AND applied_at IS NULL)
    ),
    CONSTRAINT ck_unified_fence_inbox_time CHECK (received_at > 0),
    CONSTRAINT fk_unified_fence_inbox_message FOREIGN KEY (message_id)
        REFERENCES unified_auth_session_rotation_outbox (message_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_tenant_tree_head (
    singleton_id TINYINT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (singleton_id),
    CONSTRAINT ck_unified_tenant_tree_singleton CHECK (singleton_id = 1),
    CONSTRAINT ck_unified_tenant_tree_generation CHECK (generation > 0 AND generation < 18446744073709551615)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_registry_head (
    singleton_id TINYINT UNSIGNED NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (singleton_id),
    CONSTRAINT ck_unified_registry_singleton CHECK (singleton_id = 1),
    CONSTRAINT ck_unified_registry_generation CHECK (generation > 0 AND generation < 18446744073709551615)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_resource (
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    registration_state VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (resource_type),
    CONSTRAINT ck_unified_resource_state
        CHECK (registration_state IN ('ACTIVE', 'RETIRE_REQUESTED', 'RETIRED'))
) ENGINE=InnoDB;

CREATE TABLE unified_auth_resource_action (
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (resource_type, action_code),
    CONSTRAINT fk_unified_action_resource FOREIGN KEY (resource_type)
        REFERENCES unified_auth_resource (resource_type) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_governance_batch (
    batch_id BINARY(16) NOT NULL,
    actor_user_id BINARY(16) NOT NULL,
    actor_identity_card_id BINARY(16) NOT NULL,
    actor_user_card_id BINARY(16) NOT NULL,
    actor_tenant_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    operation_count SMALLINT UNSIGNED NOT NULL,
    action_at BIGINT NOT NULL,
    batch_digest BINARY(32) NOT NULL,
    admission_digest BINARY(32) NOT NULL,
    scope_digest BINARY(32) NOT NULL,
    admission_scope_id BINARY(16) NULL,
    admission_database_fingerprint BINARY(32) NULL,
    admission_observed_at BIGINT NULL,
    admission_issued_at BIGINT NULL,
    admission_valid_until BIGINT NULL,
    admission_signature BINARY(64) NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (batch_id),
    UNIQUE KEY uq_unified_batch_authority (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id),
    CONSTRAINT ck_unified_batch_size CHECK (operation_count BETWEEN 1 AND 64),
    CONSTRAINT ck_unified_batch_time CHECK (action_at > 0 AND action_at <= committed_at),
    CONSTRAINT ck_unified_batch_signed_admission CHECK (
        (admission_scope_id IS NULL AND admission_database_fingerprint IS NULL
            AND admission_observed_at IS NULL AND admission_issued_at IS NULL
            AND admission_valid_until IS NULL AND admission_signature IS NULL)
        OR
        (admission_scope_id IS NOT NULL AND admission_database_fingerprint IS NOT NULL
            AND admission_observed_at IS NOT NULL AND admission_issued_at IS NOT NULL
            AND admission_valid_until IS NOT NULL AND admission_signature IS NOT NULL
            AND admission_scope_id <> X'00000000000000000000000000000000'
            AND admission_observed_at > 0 AND admission_issued_at >= admission_observed_at
            AND committed_at >= admission_issued_at AND committed_at < admission_valid_until)
    )
) ENGINE=InnoDB;

CREATE TABLE unified_auth_operation (
    operation_id BINARY(16) NOT NULL,
    message_id BINARY(16) NOT NULL,
    batch_id BINARY(16) NOT NULL,
    batch_ordinal SMALLINT UNSIGNED NOT NULL,
    actor_user_id BINARY(16) NOT NULL,
    actor_identity_card_id BINARY(16) NOT NULL,
    actor_user_card_id BINARY(16) NOT NULL,
    actor_tenant_id BINARY(16) NOT NULL,
    target_tenant_id BINARY(16) NOT NULL,
    event_schema_version SMALLINT UNSIGNED NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    next_generation BIGINT UNSIGNED NOT NULL,
    change_digest BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    UNIQUE KEY uq_unified_operation_message (message_id),
    UNIQUE KEY uq_unified_operation_pair (operation_id, message_id),
    UNIQUE KEY uq_unified_operation_scope_head (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, next_generation),
    UNIQUE KEY uq_unified_operation_batch_ordinal (batch_id, batch_ordinal),
    UNIQUE KEY uq_unified_operation_scope_generation (target_tenant_id, event_kind, aggregate_id, next_generation),
    UNIQUE KEY uq_unified_operation_exact_event (operation_id, message_id, target_tenant_id, event_kind, aggregate_id, previous_generation, next_generation, change_digest),
    CONSTRAINT ck_unified_operation_edition CHECK (event_schema_version = 1),
    CONSTRAINT ck_unified_operation_ordinal CHECK (batch_ordinal < 64),
    CONSTRAINT ck_unified_operation_kind
        CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_operation_generations
        CHECK (previous_generation > 0 AND next_generation < 18446744073709551615
            AND next_generation = previous_generation + 1),
    CONSTRAINT fk_unified_operation_batch FOREIGN KEY (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id)
        REFERENCES unified_auth_governance_batch (batch_id, actor_user_id, actor_identity_card_id, actor_user_card_id, actor_tenant_id, target_tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_governance_audit (
    operation_id BINARY(16) NOT NULL,
    admission_digest BINARY(32) NOT NULL,
    scope_digest BINARY(32) NOT NULL,
    change_bytes MEDIUMBLOB NOT NULL,
    confirmation_id BINARY(16) NULL,
    PRIMARY KEY (operation_id),
    CONSTRAINT ck_unified_governance_audit_change_size CHECK (OCTET_LENGTH(change_bytes) BETWEEN 1 AND 131072),
    CONSTRAINT fk_unified_governance_audit_operation FOREIGN KEY (operation_id)
        REFERENCES unified_auth_operation (operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE unified_auth_deny_audit (
    audit_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    resource_type VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    action_code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    decided_at BIGINT NOT NULL,
    payload VARBINARY(1024) NOT NULL,
    payload_digest BINARY(32) NOT NULL,
    PRIMARY KEY (audit_id),
    KEY ix_unified_deny_audit_tenant_time (tenant_id, decided_at, audit_id),
    CONSTRAINT ck_unified_deny_audit_time CHECK (decided_at > 0),
    CONSTRAINT ck_unified_deny_audit_payload CHECK (OCTET_LENGTH(payload) BETWEEN 1 AND 1024)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_mutation_outbox (
    message_id BINARY(16) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease_owner VARBINARY(255) NULL,
    lease_token BINARY(16) NULL,
    lease_generation BIGINT UNSIGNED NOT NULL,
    lease_until BIGINT NULL,
    attempt_count INT UNSIGNED NOT NULL,
    available_at BIGINT NOT NULL,
    PRIMARY KEY (message_id),
    UNIQUE KEY uq_unified_outbox_operation (operation_id),
    KEY ix_unified_outbox_pending (delivery_state, available_at, message_id),
    CONSTRAINT ck_unified_outbox_state
        CHECK (delivery_state IN ('PENDING', 'LEASED', 'DELIVERED', 'QUARANTINED')),
    CONSTRAINT ck_unified_outbox_lease CHECK (
        (delivery_state = 'LEASED' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
        OR (delivery_state <> 'LEASED' AND lease_owner IS NULL AND lease_token IS NULL AND lease_until IS NULL)
    ),
    CONSTRAINT fk_unified_outbox_operation FOREIGN KEY (operation_id, message_id)
        REFERENCES unified_auth_operation (operation_id, message_id) ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Source-side rollback marker. Its advance must occur in the same transaction
-- as the protected mutation; the independent witness is in another instance.
CREATE TABLE unified_auth_rollback_head (
    source_authority BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    source_commitment BINARY(32) NOT NULL,
    keyset_commitment BINARY(32) NOT NULL,
    root_schedule_commitment BINARY(32) NOT NULL,
    operation_id BINARY(16) NULL,
    PRIMARY KEY (source_authority),
    CONSTRAINT ck_rollback_head_generation CHECK (generation > 0 AND generation < 18446744073709551615),
    CONSTRAINT ck_rollback_head_hashes CHECK (source_authority <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND source_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND keyset_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND root_schedule_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000')
) ENGINE=InnoDB;

-- Candidate atomic publication path. Heads must be installed from independently
-- verified initial state; a missing head must never be auto-created on writes.
CREATE TABLE unified_auth_atomic_scope_head (
    publication_revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    source_generation BIGINT UNSIGNED NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    commitment_hash BINARY(32) NOT NULL,
    PRIMARY KEY (tenant_id, event_kind, aggregate_id),
    CONSTRAINT ck_atomic_head_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_atomic_head_generation CHECK (source_generation > 0 AND source_generation < 18446744073709551615),
    CONSTRAINT ck_atomic_head_hashes CHECK (artifact_hash <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND commitment_hash <> X'0000000000000000000000000000000000000000000000000000000000000000')
) ENGINE=InnoDB;

CREATE TABLE unified_auth_atomic_scope_commit (
    publication_revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
    batch_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    source_generation BIGINT UNSIGNED NOT NULL,
    previous_artifact_hash BINARY(32) NOT NULL,
    previous_commitment_hash BINARY(32) NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    commitment_hash BINARY(32) NOT NULL,
    commitment_signature BINARY(64) NOT NULL,
    event_count SMALLINT UNSIGNED NOT NULL,
    recorded_at BIGINT NOT NULL,
    PRIMARY KEY (batch_id, tenant_id, event_kind, aggregate_id),
    UNIQUE KEY uq_atomic_scope_revision (tenant_id,event_kind,aggregate_id,publication_revision),
    UNIQUE KEY uq_atomic_scope_generation (tenant_id, event_kind, aggregate_id, source_generation),
    CONSTRAINT ck_atomic_commit_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_atomic_commit_generation CHECK (previous_generation > 0 AND source_generation < 18446744073709551615
        AND event_count BETWEEN 1 AND 64 AND source_generation = previous_generation + event_count),
    CONSTRAINT ck_atomic_commit_time CHECK (recorded_at > 0),
    CONSTRAINT fk_atomic_commit_batch FOREIGN KEY (batch_id) REFERENCES unified_auth_governance_batch (batch_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

-- Batch-level key identity and witness epoch for the new signed path.
CREATE TABLE unified_auth_witnessed_governance (
    batch_id BINARY(16) NOT NULL,
    witness_generation BIGINT UNSIGNED NOT NULL,
    key_id BINARY(32) NOT NULL,
    payload_digest BINARY(32) NOT NULL,
    signature BINARY(64) NOT NULL,
    PRIMARY KEY (batch_id),
    CONSTRAINT fk_witnessed_governance_batch FOREIGN KEY (batch_id)
        REFERENCES unified_auth_governance_batch (batch_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ck_witnessed_governance_generation CHECK (witness_generation > 1 AND witness_generation < 18446744073709551615)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_publication_bootstrap (
    initial_commitment BINARY(32) NOT NULL,
    bootstrap_id BINARY(16) NOT NULL,
    tenant_id BINARY(16) NOT NULL,
    event_kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    aggregate_id BINARY(16) NOT NULL,
    initial_source_generation BIGINT UNSIGNED NOT NULL,
    artifact_hash BINARY(32) NOT NULL,
    approval_digest BINARY(32) NOT NULL,
    evidence_reference VARBINARY(255) NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (bootstrap_id),
    UNIQUE KEY uq_unified_bootstrap_scope (tenant_id, event_kind, aggregate_id),
    UNIQUE KEY uq_unified_bootstrap_exact (bootstrap_id, tenant_id, event_kind, aggregate_id, initial_source_generation, artifact_hash),
    CONSTRAINT ck_unified_bootstrap_kind CHECK (event_kind IN ('CARD_BINDING_CHANGED', 'RULE_SET_VERSION_CHANGED')),
    CONSTRAINT ck_unified_bootstrap_generation CHECK (initial_source_generation = 1),
    CONSTRAINT ck_unified_bootstrap_evidence CHECK (OCTET_LENGTH(evidence_reference) > 0),
    CONSTRAINT ck_unified_bootstrap_time CHECK (created_at > 0)
) ENGINE=InnoDB;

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
            REFERENCES memory_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_actor_card FOREIGN KEY (actor_user_card_id, actor_user_id, tenant_id)
            REFERENCES memory_user_card (user_card_id, user_id, tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_actor_session FOREIGN KEY (actor_session_id)
            REFERENCES unified_auth_session (session_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_identity FOREIGN KEY (created_identity_card_id, created_user_id)
            REFERENCES memory_identity_card (identity_card_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_unified_identity_create_credential FOREIGN KEY (created_credential_id, created_user_id)
            REFERENCES unified_auth_credential (credential_id, user_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_session_operation_key (
        operation_id BINARY(16) NOT NULL,
        operation_kind VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        user_id BINARY(16) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_session_op_user (user_id, created_at),
        CONSTRAINT ck_unified_session_op_id CHECK (operation_id <> X'00000000000000000000000000000000'),
        CONSTRAINT ck_unified_session_op_user CHECK (user_id <> X'00000000000000000000000000000000'),
        CONSTRAINT ck_unified_session_op_kind CHECK (operation_kind IN ('LOGIN','REFRESH','SWITCH','LOGOUT','CREDREV','FACTOR')),
        CONSTRAINT ck_unified_session_op_time CHECK (created_at > 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_identity_security_audit (
        operation_id BINARY(16) NOT NULL,
        event_kind VARBINARY(32) NOT NULL,
        user_id BINARY(16) NOT NULL,
        identity_card_id BINARY(16) NOT NULL,
        identity_generation BIGINT UNSIGNED NOT NULL,
        credential_id BINARY(16) NOT NULL,
        credential_generation BIGINT UNSIGNED NOT NULL,
        input_bytes VARBINARY(256) NOT NULL,
        input_digest BINARY(32) NOT NULL,
        output_bytes VARBINARY(16384) NOT NULL,
        output_digest BINARY(32) NOT NULL,
        created_at BIGINT NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_identity_sec_actor (user_id, created_at),
        CONSTRAINT ck_unified_identity_sec_operation CHECK (operation_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_user CHECK (user_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_card CHECK (identity_card_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_id_generation CHECK (identity_generation > 0 AND identity_generation < 18446744073709551615),
        CONSTRAINT ck_unified_identity_sec_credential CHECK (credential_id <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_identity_sec_generation CHECK (credential_generation > 0 AND credential_generation < 18446744073709551615),
        CONSTRAINT ck_unified_identity_sec_kind CHECK (OCTET_LENGTH(event_kind) BETWEEN 1 AND 32),
        CONSTRAINT ck_unified_identity_sec_input CHECK (OCTET_LENGTH(input_bytes) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_identity_sec_output CHECK (OCTET_LENGTH(output_bytes) BETWEEN 1 AND 16384),
        CONSTRAINT ck_unified_identity_sec_time CHECK (created_at > 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_replay_clock (
        app_id VARBINARY(64) NOT NULL,
        last_database_time BIGINT NOT NULL,
        PRIMARY KEY (app_id),
        CONSTRAINT ck_unified_sdk_replay_clock_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_replay_clock_time CHECK (last_database_time >= 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_replay_claim (
        app_id VARBINARY(64) NOT NULL,
        nonce_digest BINARY(32) NOT NULL,
        request_digest BINARY(32) NOT NULL,
        claim_token BINARY(16) NOT NULL,
        created_at BIGINT NOT NULL,
        request_valid_until BIGINT NOT NULL,
        retain_until BIGINT NOT NULL,
        PRIMARY KEY (app_id, nonce_digest),
        KEY ix_unified_sdk_replay_retention (app_id, retain_until),
        CONSTRAINT ck_unified_sdk_replay_claim_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_replay_claim_nonce CHECK (nonce_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_unified_sdk_replay_claim_request CHECK (request_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT ck_unified_sdk_replay_claim_token CHECK (claim_token <> 0x00000000000000000000000000000000),
        CONSTRAINT ck_unified_sdk_replay_claim_times CHECK (created_at > 0 AND request_valid_until > created_at AND retain_until > request_valid_until)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_mapping_change (
        operation_id BINARY(16) NOT NULL,
        app_id VARBINARY(64) NOT NULL,
        kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        record_bytes VARBINARY(2048) NOT NULL,
        record_digest BINARY(32) NOT NULL,
        actor_user_id BINARY(16) NOT NULL,
        actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL,
        actor_tenant_id BINARY(16) NOT NULL,
        target_tenant_id BINARY(16) NOT NULL,
        scope_id BINARY(16) NOT NULL,
        database_fingerprint BINARY(32) NOT NULL,
        scope_digest BINARY(32) NOT NULL,
        request_digest BINARY(32) NOT NULL,
        decisions_digest BINARY(32) NOT NULL,
        issued_at BIGINT NOT NULL,
        valid_until BIGINT NOT NULL,
        recorded_at BIGINT NOT NULL,
        signature BINARY(64) NOT NULL,
        PRIMARY KEY (operation_id),
        KEY ix_unified_sdk_mapping_change_app (app_id, recorded_at),
        CONSTRAINT ck_unified_sdk_mapping_change_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_change_kind CHECK (kind IN ('APPLICATION', 'SUBJECT', 'TENANT')),
        CONSTRAINT ck_unified_sdk_mapping_change_bytes CHECK (OCTET_LENGTH(record_bytes) BETWEEN 1 AND 2048),
        CONSTRAINT ck_unified_sdk_mapping_change_time CHECK (issued_at > 0 AND recorded_at >= issued_at AND recorded_at < valid_until)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_mapping_application (
        app_id VARBINARY(64) NOT NULL,
        registration_digest BINARY(32) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id),
        CONSTRAINT ck_unified_sdk_mapping_app_id CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_app_generation CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_app_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_app_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_mapping_subject (
        app_id VARBINARY(64) NOT NULL,
        scope_tenant_id BINARY(16) NOT NULL,
        issuer VARBINARY(256) NOT NULL,
        subject VARBINARY(256) NOT NULL,
        user_id BINARY(16) NOT NULL,
        identity_card_id BINARY(16) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id, scope_tenant_id, issuer, subject),
        KEY ix_unified_sdk_mapping_subject_user (user_id, scope_tenant_id),
        CONSTRAINT ck_unified_sdk_mapping_subject_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_subject_issuer CHECK (OCTET_LENGTH(issuer) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_subject_name CHECK (OCTET_LENGTH(subject) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_subject_gen CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_subject_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_subject_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_mapping_tenant (
        app_id VARBINARY(64) NOT NULL,
        external_tenant_id VARBINARY(256) NOT NULL,
        tenant_id BINARY(16) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        mapping_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        valid_until BIGINT NOT NULL,
        operation_id BINARY(16) NOT NULL,
        PRIMARY KEY (app_id, external_tenant_id),
        KEY ix_unified_sdk_mapping_tenant_target (tenant_id),
        CONSTRAINT ck_unified_sdk_mapping_tenant_app CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64),
        CONSTRAINT ck_unified_sdk_mapping_tenant_external CHECK (OCTET_LENGTH(external_tenant_id) BETWEEN 1 AND 256),
        CONSTRAINT ck_unified_sdk_mapping_tenant_gen CHECK (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_mapping_tenant_state CHECK (mapping_state IN ('ACTIVE', 'DISABLED', 'REVOKED')),
        CONSTRAINT ck_unified_sdk_mapping_tenant_until CHECK (valid_until > 0)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sdk_mapping_history (
        key_digest BINARY(32) NOT NULL,
        generation BIGINT UNSIGNED NOT NULL,
        operation_id BINARY(16) NOT NULL,
        record_digest BINARY(32) NOT NULL,
        scope_bytes VARBINARY(1024) NOT NULL,
        PRIMARY KEY (key_digest, generation),
        UNIQUE KEY ux_unified_sdk_history_operation (operation_id),
        CONSTRAINT ck_unified_sdk_history_generation CHECK
            (generation > 0 AND generation < 18446744073709551615),
        CONSTRAINT ck_unified_sdk_history_scope CHECK (OCTET_LENGTH(scope_bytes) BETWEEN 1 AND 1024)
    ) ENGINE=InnoDB;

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

CREATE TABLE unified_auth_credential_revocation (
    operation_id BINARY(16) NOT NULL,
    kind VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    user_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    actor_session_id BINARY(16) NOT NULL,
    previous_refresh_token_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    new_generation BIGINT UNSIGNED NOT NULL,
    revoked_sessions INT UNSIGNED NOT NULL,
    revoked_families INT UNSIGNED NOT NULL,
    revoked_access_tokens INT UNSIGNED NOT NULL,
    revoked_refresh_tokens INT UNSIGNED NOT NULL,
    request_digest BINARY(32) NOT NULL,
    committed_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    KEY ix_unified_credential_revocation_credential (credential_id, committed_at),
    CONSTRAINT ck_unified_credential_rev_kind CHECK (kind = 'CREDENTIAL_REVOKE'),
    CONSTRAINT ck_unified_credential_rev_ids CHECK (
        operation_id <> 0x00000000000000000000000000000000
        AND user_id <> 0x00000000000000000000000000000000
        AND credential_id <> 0x00000000000000000000000000000000
        AND actor_session_id <> 0x00000000000000000000000000000000
        AND previous_refresh_token_id <> 0x00000000000000000000000000000000
    ),
    CONSTRAINT ck_unified_credential_rev_generation CHECK (
        previous_generation > 0
        AND new_generation = previous_generation + 1
        AND new_generation < 18446744073709551615
    ),
    CONSTRAINT ck_unified_credential_rev_counts CHECK (
        revoked_sessions BETWEEN 1 AND 1024
        AND revoked_families BETWEEN 1 AND 1024
        AND revoked_access_tokens <= 262144
        AND revoked_refresh_tokens <= 262144
    ),
    CONSTRAINT ck_unified_credential_rev_time CHECK (committed_at > 0),
    CONSTRAINT fk_unified_credential_rev_credential FOREIGN KEY (credential_id, user_id)
        REFERENCES unified_auth_credential (credential_id, user_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB;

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

CREATE TABLE unified_auth_sdk_replay_budget (
        app_id VARBINARY(64) NOT NULL, claim_count INT UNSIGNED NOT NULL,
        PRIMARY KEY (app_id),
        CONSTRAINT ck_sdk_replay_budget CHECK (OCTET_LENGTH(app_id) BETWEEN 1 AND 64 AND claim_count<=8192)
    ) ENGINE=InnoDB;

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

CREATE TABLE unified_auth_gf_cluster (
        cluster_id BINARY(16) NOT NULL, database_fingerprint BINARY(32) NOT NULL,
        membership_generation BIGINT UNSIGNED NOT NULL, membership_digest BINARY(32) NOT NULL,
        member_count SMALLINT UNSIGNED NOT NULL, barrier_count INT UNSIGNED NOT NULL,
        revision BIGINT UNSIGNED NOT NULL, PRIMARY KEY(cluster_id),
        CONSTRAINT ck_gf_cluster_facts CHECK (cluster_id<>0x00000000000000000000000000000000
            AND database_fingerprint<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND membership_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND membership_generation BETWEEN 1 AND 18446744073709551614
            AND member_count BETWEEN 1 AND 256 AND barrier_count<=4096
            AND revision BETWEEN 1 AND 18446744073709551614)
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_member (
        cluster_id BINARY(16) NOT NULL, node_id BINARY(16) NOT NULL,
        verification_key BINARY(32) NOT NULL, incarnation_id BINARY(16) NULL,
        node_generation BIGINT UNSIGNED NOT NULL, membership_generation BIGINT UNSIGNED NOT NULL,
        node_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        reconciled_digest BINARY(32) NULL, PRIMARY KEY(cluster_id,node_id),
        UNIQUE KEY uq_gf_member_key(cluster_id,verification_key),
        CONSTRAINT ck_gf_member_facts CHECK (node_id<>0x00000000000000000000000000000000
            AND verification_key<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND (incarnation_id IS NULL OR incarnation_id<>0x00000000000000000000000000000000)
            AND membership_generation BETWEEN 1 AND 18446744073709551614
            AND node_generation<=18446744073709551614),
        CONSTRAINT ck_gf_member_state CHECK ((node_state='ISOLATED' AND reconciled_digest IS NULL)
            OR (node_state='RECOVERING' AND incarnation_id IS NOT NULL AND reconciled_digest IS NULL)
            OR (node_state='READY' AND incarnation_id IS NOT NULL AND node_generation>0
                AND reconciled_digest IS NOT NULL
                AND reconciled_digest<>0x0000000000000000000000000000000000000000000000000000000000000000)),
        CONSTRAINT fk_gf_member_cluster FOREIGN KEY(cluster_id)
            REFERENCES unified_auth_gf_cluster(cluster_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_member_transition (
        operation_id BINARY(16) NOT NULL, cluster_id BINARY(16) NOT NULL,
        node_id BINARY(16) NOT NULL, expected_revision BIGINT UNSIGNED NOT NULL,
        from_generation BIGINT UNSIGNED NOT NULL, to_generation BIGINT UNSIGNED NOT NULL,
        from_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        to_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        from_incarnation BINARY(16) NULL, to_incarnation BINARY(16) NOT NULL,
        signed_payload VARBINARY(256) NOT NULL, payload_sha256 BINARY(32) NOT NULL,
        signature BINARY(64) NOT NULL, recorded_at BIGINT NOT NULL,
        PRIMARY KEY(operation_id), UNIQUE KEY uq_gf_member_transition_generation(cluster_id,node_id,to_generation),
        CONSTRAINT ck_gf_member_transition_facts CHECK (
            operation_id<>0x00000000000000000000000000000000
            AND expected_revision BETWEEN 1 AND 18446744073709551613
            AND from_generation<=18446744073709551613 AND to_generation=from_generation+1
            AND to_incarnation<>0x00000000000000000000000000000000
            AND (from_incarnation IS NULL OR from_incarnation<>0x00000000000000000000000000000000)
            AND OCTET_LENGTH(signed_payload) BETWEEN 1 AND 256
            AND payload_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            AND recorded_at>0),
        CONSTRAINT ck_gf_member_transition_shape CHECK (
            (from_state IN ('READY','RECOVERING') AND to_state='ISOLATED'
                AND from_generation>0 AND from_incarnation IS NOT NULL AND to_incarnation=from_incarnation)
            OR (from_state='ISOLATED' AND to_state='RECOVERING'
                AND ((from_generation=0 AND from_incarnation IS NULL)
                    OR (from_generation>0 AND from_incarnation IS NOT NULL AND to_incarnation<>from_incarnation)))
            OR (from_state='RECOVERING' AND to_state='READY'
                AND from_generation>0 AND from_incarnation IS NOT NULL
                AND to_incarnation=from_incarnation)),
        CONSTRAINT fk_gf_member_transition_member FOREIGN KEY(cluster_id,node_id)
            REFERENCES unified_auth_gf_member(cluster_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_barrier (
        batch_id BINARY(16) NOT NULL, cluster_id BINARY(16) NOT NULL,
        batch_digest BINARY(32) NOT NULL, plan_digest BINARY(32) NOT NULL,
        membership_generation BIGINT UNSIGNED NOT NULL, membership_digest BINARY(32) NOT NULL,
        expected_nodes SMALLINT UNSIGNED NOT NULL, scope_count SMALLINT UNSIGNED NOT NULL,
        actor_user_id BINARY(16) NOT NULL, actor_identity_card_id BINARY(16) NOT NULL,
        actor_user_card_id BINARY(16) NOT NULL, actor_tenant_id BINARY(16) NOT NULL,
        target_tenant_id BINARY(16) NOT NULL, request_digest BINARY(32) NOT NULL,
        admission_scope_id BINARY(16) NOT NULL, admission_scope_digest BINARY(32) NOT NULL,
        admission_decisions_digest BINARY(32) NOT NULL, admission_observed_at BIGINT NOT NULL,
        admission_issued_at BIGINT NOT NULL, admission_valid_until BIGINT NOT NULL,
        admission_signature BINARY(64) NOT NULL, plan_signature BINARY(64) NOT NULL,
        barrier_state VARCHAR(20) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        transition_generation BIGINT UNSIGNED NOT NULL, created_at BIGINT NOT NULL,
        action_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL, PRIMARY KEY(batch_id),
        UNIQUE KEY uq_gf_barrier_cluster_batch(cluster_id,batch_id),
        KEY ix_gf_barrier_state(cluster_id,barrier_state,updated_at,batch_id),
        CONSTRAINT ck_gf_barrier_facts CHECK (batch_id<>0x00000000000000000000000000000000
            AND batch_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND plan_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND membership_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND request_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND membership_generation BETWEEN 1 AND 18446744073709551614
            AND transition_generation BETWEEN 1 AND 18446744073709551614
            AND expected_nodes BETWEEN 1 AND 256 AND scope_count BETWEEN 1 AND 64
            AND action_at>0 AND action_at<=created_at AND updated_at>=created_at),
        CONSTRAINT ck_gf_barrier_state CHECK (barrier_state IN
            ('PREPARING','FENCED','COMMIT_UNKNOWN','COMMITTED','PUBLISHED','COMPLETE','ABORTED','QUARANTINED')),
        CONSTRAINT ck_gf_barrier_admission CHECK (actor_user_id<>0x00000000000000000000000000000000
            AND actor_identity_card_id<>0x00000000000000000000000000000000
            AND actor_user_card_id<>0x00000000000000000000000000000000
            AND actor_tenant_id<>0x00000000000000000000000000000000
            AND target_tenant_id<>0x00000000000000000000000000000000
            AND admission_scope_id<>0x00000000000000000000000000000000
            AND admission_scope_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND admission_decisions_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND admission_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 AND plan_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            AND admission_observed_at>0 AND admission_issued_at>=admission_observed_at
            AND admission_valid_until>admission_issued_at),
        CONSTRAINT fk_gf_barrier_cluster FOREIGN KEY(cluster_id)
            REFERENCES unified_auth_gf_cluster(cluster_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_scope (
        batch_id BINARY(16) NOT NULL, scope_ordinal SMALLINT UNSIGNED NOT NULL,
        scope_kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        tenant_id BINARY(16) NOT NULL, aggregate_id BINARY(16) NOT NULL,
        PRIMARY KEY(batch_id,scope_ordinal), UNIQUE KEY uq_gf_scope(batch_id,scope_kind,tenant_id,aggregate_id),
        CONSTRAINT ck_gf_scope_shape CHECK (scope_ordinal<64
            AND aggregate_id<>0x00000000000000000000000000000000
            AND ((scope_kind='CARD' AND tenant_id<>0x00000000000000000000000000000000)
              OR (scope_kind='RULE_SET' AND tenant_id=0x00000000000000000000000000000000))),
        CONSTRAINT fk_gf_scope_barrier FOREIGN KEY(batch_id)
            REFERENCES unified_auth_gf_barrier(batch_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_participant (
        cluster_id BINARY(16) NOT NULL, batch_id BINARY(16) NOT NULL, node_id BINARY(16) NOT NULL,
        participant_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        incarnation_id BINARY(16) NULL, node_generation BIGINT UNSIGNED NULL,
        fenced_evidence BINARY(32) NULL, fenced_signature BINARY(64) NULL,
        applied_evidence BINARY(32) NULL, applied_signature BINARY(64) NULL,
        row_generation BIGINT UNSIGNED NOT NULL, updated_at BIGINT NOT NULL,
        PRIMARY KEY(batch_id,node_id), KEY ix_gf_participant_member(cluster_id,node_id),
        CONSTRAINT ck_gf_participant_facts CHECK (node_id<>0x00000000000000000000000000000000
            AND row_generation BETWEEN 1 AND 18446744073709551614 AND updated_at>0),
        CONSTRAINT ck_gf_participant_state CHECK
            ((participant_state='WAITING' AND incarnation_id IS NULL AND node_generation IS NULL
                AND fenced_evidence IS NULL AND fenced_signature IS NULL AND applied_evidence IS NULL AND applied_signature IS NULL)
             OR (participant_state='FENCED' AND incarnation_id IS NOT NULL
                AND incarnation_id<>0x00000000000000000000000000000000
                AND node_generation IS NOT NULL AND node_generation BETWEEN 1 AND 18446744073709551614
                AND fenced_evidence IS NOT NULL AND fenced_evidence<>0x0000000000000000000000000000000000000000000000000000000000000000
                AND fenced_signature IS NOT NULL AND fenced_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
                AND applied_evidence IS NULL AND applied_signature IS NULL)
             OR (participant_state='APPLIED' AND incarnation_id IS NOT NULL
                AND incarnation_id<>0x00000000000000000000000000000000
                AND node_generation IS NOT NULL AND node_generation BETWEEN 1 AND 18446744073709551614
                AND fenced_evidence IS NOT NULL AND fenced_evidence<>0x0000000000000000000000000000000000000000000000000000000000000000
                AND fenced_signature IS NOT NULL AND fenced_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
                AND applied_evidence IS NOT NULL AND applied_evidence<>0x0000000000000000000000000000000000000000000000000000000000000000
                AND applied_signature IS NOT NULL AND applied_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000)),
        CONSTRAINT fk_gf_participant_barrier FOREIGN KEY(cluster_id,batch_id)
            REFERENCES unified_auth_gf_barrier(cluster_id,batch_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_gf_participant_member FOREIGN KEY(cluster_id,node_id)
            REFERENCES unified_auth_gf_member(cluster_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_ack_history (
        batch_id BINARY(16) NOT NULL, node_id BINARY(16) NOT NULL,
        incarnation_id BINARY(16) NOT NULL, node_generation BIGINT UNSIGNED NOT NULL,
        ack_phase VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        evidence_digest BINARY(32) NOT NULL, signature BINARY(64) NOT NULL, recorded_at BIGINT NOT NULL,
        PRIMARY KEY(batch_id,node_id,node_generation,ack_phase),
        CONSTRAINT ck_gf_ack_facts CHECK (incarnation_id<>0x00000000000000000000000000000000
            AND node_generation BETWEEN 1 AND 18446744073709551614
            AND ack_phase IN ('FENCED','APPLIED') AND recorded_at>0
            AND signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
            AND evidence_digest<>0x0000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT fk_gf_ack_participant FOREIGN KEY(batch_id,node_id)
            REFERENCES unified_auth_gf_participant(batch_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_outbox (
        message_id BINARY(16) NOT NULL, batch_id BINARY(16) NOT NULL,
        transition_generation BIGINT UNSIGNED NOT NULL,
        notice_kind VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        wire_bytes MEDIUMBLOB NOT NULL, wire_sha256 BINARY(32) NOT NULL,
        delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        lease_owner BINARY(16) NULL, lease_token BINARY(16) NULL,
        lease_generation BIGINT UNSIGNED NOT NULL, lease_until BIGINT NULL,
        attempt_count INT UNSIGNED NOT NULL, available_at BIGINT NOT NULL,
        PRIMARY KEY(message_id), UNIQUE KEY uq_gf_outbox_transition(batch_id,transition_generation),
        KEY ix_gf_outbox_pending(delivery_state,available_at,message_id),
        CONSTRAINT ck_gf_outbox_facts CHECK (message_id<>0x00000000000000000000000000000000
            AND transition_generation BETWEEN 1 AND 18446744073709551614
            AND notice_kind IN ('PREPARE','PUBLISHED','CANCELLED') AND OCTET_LENGTH(wire_bytes) BETWEEN 1 AND 8388608
            AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND lease_generation<=18446744073709551614 AND available_at>0
            AND ((lease_generation=0 AND attempt_count=0 AND lease_token IS NULL AND delivery_state='PENDING')
                OR (lease_generation>0 AND lease_generation=attempt_count AND attempt_count<=8
                    AND lease_token IS NOT NULL AND lease_token<>0x00000000000000000000000000000000))),
        CONSTRAINT ck_gf_outbox_state CHECK (delivery_state IN ('PENDING','LEASED','SENDING','DELIVERED','IN_DOUBT','QUARANTINED')),
        -- Retain the last token after dispatch so unknown outcomes can be reconciled.
        CONSTRAINT ck_gf_outbox_lease CHECK ((delivery_state IN ('LEASED','SENDING') AND lease_owner IS NOT NULL
            AND lease_owner<>0x00000000000000000000000000000000 AND lease_token IS NOT NULL
            AND lease_until IS NOT NULL AND lease_until>0)
            OR (delivery_state NOT IN ('LEASED','SENDING') AND lease_owner IS NULL AND lease_until IS NULL)),
        CONSTRAINT fk_gf_outbox_barrier FOREIGN KEY(batch_id)
            REFERENCES unified_auth_gf_barrier(batch_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_recovery_set (
        operation_id BINARY(16) NOT NULL, cluster_id BINARY(16) NOT NULL,
        node_id BINARY(16) NOT NULL, incarnation_id BINARY(16) NOT NULL,
        node_generation BIGINT UNSIGNED NOT NULL, cluster_revision BIGINT UNSIGNED NOT NULL,
        claim_count INT UNSIGNED NOT NULL, claims_digest BINARY(32) NOT NULL,
        signature BINARY(64) NOT NULL, recorded_at BIGINT NOT NULL,
        PRIMARY KEY(operation_id), KEY ix_gf_recovery_set_member(cluster_id,node_id,node_generation),
        CONSTRAINT ck_gf_recovery_set_facts CHECK (
            operation_id<>0x00000000000000000000000000000000 AND incarnation_id<>0x00000000000000000000000000000000
            AND node_generation BETWEEN 1 AND 18446744073709551614
            AND cluster_revision BETWEEN 1 AND 18446744073709551614 AND claim_count<=4096 AND recorded_at>0
            AND claims_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT fk_gf_recovery_set_member FOREIGN KEY(cluster_id,node_id)
            REFERENCES unified_auth_gf_member(cluster_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_gf_recovery_claim (
        operation_id BINARY(16) NOT NULL, batch_id BINARY(16) NOT NULL,
        claim_phase VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        evidence_digest BINARY(32) NOT NULL, next_live_digest BINARY(32) NULL,
        signature BINARY(64) NOT NULL,
        PRIMARY KEY(operation_id,batch_id), KEY ix_gf_recovery_claim_batch(batch_id),
        CONSTRAINT ck_gf_recovery_claim_facts CHECK (
            ((claim_phase='PREPARING' AND next_live_digest IS NOT NULL
              AND next_live_digest<>0x0000000000000000000000000000000000000000000000000000000000000000)
             OR (claim_phase IN ('COMMITTED','PUBLISHED') AND next_live_digest IS NULL))
            AND evidence_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT fk_gf_recovery_claim_set FOREIGN KEY(operation_id)
            REFERENCES unified_auth_gf_recovery_set(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_gf_recovery_claim_barrier FOREIGN KEY(batch_id)
            REFERENCES unified_auth_gf_barrier(batch_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_cluster_state (
        cluster_id BINARY(16) NOT NULL, barrier_count INT UNSIGNED NOT NULL,
        revision BIGINT UNSIGNED NOT NULL, PRIMARY KEY(cluster_id),
        CONSTRAINT ck_sf_cluster_facts CHECK (barrier_count<=4096
            AND revision BETWEEN 1 AND 18446744073709551614),
        CONSTRAINT fk_sf_cluster FOREIGN KEY(cluster_id)
            REFERENCES unified_auth_gf_cluster(cluster_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_barrier (
        operation_id BINARY(16) NOT NULL, cluster_id BINARY(16) NOT NULL,
        plan_digest BINARY(32) NOT NULL, signed_plan VARBINARY(16693) NOT NULL,
        signed_admission VARBINARY(200) NOT NULL,
        request_digest BINARY(32) NOT NULL, membership_generation BIGINT UNSIGNED NOT NULL,
        membership_digest BINARY(32) NOT NULL, cluster_revision BIGINT UNSIGNED NOT NULL,
        expected_nodes SMALLINT UNSIGNED NOT NULL, scope_count SMALLINT UNSIGNED NOT NULL,
        barrier_state VARCHAR(20) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        transition_generation BIGINT UNSIGNED NOT NULL, created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL, PRIMARY KEY(operation_id),
        UNIQUE KEY uq_sf_barrier_cluster_operation(cluster_id,operation_id),
        KEY ix_sf_barrier_state(cluster_id,barrier_state,updated_at,operation_id),
        CONSTRAINT ck_sf_barrier_facts CHECK (
            operation_id<>0x00000000000000000000000000000000
            AND plan_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND request_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND membership_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND OCTET_LENGTH(signed_plan) BETWEEN 277 AND 16693 AND OCTET_LENGTH(signed_admission)=200
            AND membership_generation BETWEEN 1 AND 18446744073709551614
            AND cluster_revision BETWEEN 1 AND 18446744073709551614
            AND transition_generation BETWEEN 1 AND 18446744073709551614
            AND expected_nodes BETWEEN 1 AND 256 AND scope_count BETWEEN 1 AND 1025
            AND created_at>0 AND updated_at>=created_at),
        CONSTRAINT ck_sf_barrier_state CHECK (barrier_state IN
            ('PREPARING','FENCED','COMMIT_UNKNOWN','COMMITTED','PUBLISHED','COMPLETE','ABORTED','QUARANTINED')),
        CONSTRAINT fk_sf_barrier_cluster FOREIGN KEY(cluster_id)
            REFERENCES unified_auth_sf_cluster_state(cluster_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_scope (
        operation_id BINARY(16) NOT NULL, scope_ordinal SMALLINT UNSIGNED NOT NULL,
        scope_kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        aggregate_id BINARY(16) NOT NULL, session_family_id BINARY(16) NULL,
        PRIMARY KEY(operation_id,scope_ordinal),
        UNIQUE KEY uq_sf_scope(operation_id,scope_kind,aggregate_id),
        KEY ix_sf_scope_writer(scope_kind,aggregate_id,operation_id),
        KEY ix_sf_scope_family(scope_kind,session_family_id,operation_id),
        CONSTRAINT ck_sf_scope_facts CHECK (scope_ordinal<1025
            AND scope_kind IN ('SESSION','FAMILY','CREDENTIAL')
            AND aggregate_id<>0x00000000000000000000000000000000
            AND ((scope_kind='SESSION' AND session_family_id IS NOT NULL
                    AND session_family_id<>0x00000000000000000000000000000000)
                OR (scope_kind IN ('FAMILY','CREDENTIAL') AND session_family_id IS NULL))),
        CONSTRAINT fk_sf_scope_barrier FOREIGN KEY(operation_id)
            REFERENCES unified_auth_sf_barrier(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_participant (
        cluster_id BINARY(16) NOT NULL, operation_id BINARY(16) NOT NULL, node_id BINARY(16) NOT NULL,
        participant_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        incarnation_id BINARY(16) NULL, node_generation BIGINT UNSIGNED NULL,
        fenced_revision BIGINT UNSIGNED NULL, applied_revision BIGINT UNSIGNED NULL,
        fenced_evidence BINARY(32) NULL, fenced_signature BINARY(64) NULL,
        applied_evidence BINARY(32) NULL, applied_signature BINARY(64) NULL,
        row_generation BIGINT UNSIGNED NOT NULL, updated_at BIGINT NOT NULL,
        PRIMARY KEY(operation_id,node_id), KEY ix_sf_participant_member(cluster_id,node_id),
        CONSTRAINT ck_sf_participant_facts CHECK (
            node_id<>0x00000000000000000000000000000000
            AND row_generation BETWEEN 1 AND 18446744073709551614 AND updated_at>0),
        CONSTRAINT ck_sf_participant_state CHECK (
            (participant_state='WAITING' AND incarnation_id IS NULL AND node_generation IS NULL
                AND fenced_revision IS NULL AND applied_revision IS NULL
                AND fenced_evidence IS NULL AND fenced_signature IS NULL AND applied_evidence IS NULL AND applied_signature IS NULL)
            OR (participant_state IN ('FENCED','APPLIED') AND incarnation_id IS NOT NULL
                AND incarnation_id<>0x00000000000000000000000000000000
                AND node_generation IS NOT NULL AND node_generation BETWEEN 1 AND 18446744073709551614
                AND fenced_revision IS NOT NULL AND fenced_revision BETWEEN 1 AND 18446744073709551614
                AND fenced_evidence IS NOT NULL AND fenced_evidence<>0x0000000000000000000000000000000000000000000000000000000000000000
                AND fenced_signature IS NOT NULL AND fenced_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
                AND ((participant_state='FENCED' AND applied_revision IS NULL AND applied_evidence IS NULL AND applied_signature IS NULL)
                    OR (participant_state='APPLIED' AND applied_evidence IS NOT NULL AND applied_signature IS NOT NULL
                        AND applied_revision IS NOT NULL AND applied_revision BETWEEN 1 AND 18446744073709551614
                        AND applied_evidence<>0x0000000000000000000000000000000000000000000000000000000000000000
                        AND applied_signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000)))),
        CONSTRAINT fk_sf_participant_barrier FOREIGN KEY(cluster_id,operation_id)
            REFERENCES unified_auth_sf_barrier(cluster_id,operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
        CONSTRAINT fk_sf_participant_member FOREIGN KEY(cluster_id,node_id)
            REFERENCES unified_auth_gf_member(cluster_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_ack_history (
        operation_id BINARY(16) NOT NULL, node_id BINARY(16) NOT NULL,
        incarnation_id BINARY(16) NOT NULL, node_generation BIGINT UNSIGNED NOT NULL,
        cluster_revision BIGINT UNSIGNED NOT NULL,
        ack_phase VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        evidence_digest BINARY(32) NOT NULL, signature BINARY(64) NOT NULL, recorded_at BIGINT NOT NULL,
        PRIMARY KEY(operation_id,node_id,node_generation,cluster_revision,ack_phase),
        CONSTRAINT ck_sf_ack_facts CHECK (incarnation_id<>0x00000000000000000000000000000000
            AND node_generation BETWEEN 1 AND 18446744073709551614
            AND cluster_revision BETWEEN 1 AND 18446744073709551614
            AND ack_phase IN ('FENCED','APPLIED') AND recorded_at>0
            AND evidence_digest<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND signature<>0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000),
        CONSTRAINT fk_sf_ack_participant FOREIGN KEY(operation_id,node_id)
            REFERENCES unified_auth_sf_participant(operation_id,node_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

CREATE TABLE unified_auth_sf_outbox (
        message_id BINARY(16) NOT NULL, operation_id BINARY(16) NOT NULL,
        transition_generation BIGINT UNSIGNED NOT NULL,
        notice_kind VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        wire_bytes VARBINARY(20000) NOT NULL, wire_sha256 BINARY(32) NOT NULL,
        delivery_state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        lease_owner BINARY(16) NULL, lease_token BINARY(16) NULL,
        lease_generation BIGINT UNSIGNED NOT NULL, lease_until BIGINT NULL,
        attempt_count INT UNSIGNED NOT NULL, created_at BIGINT NOT NULL, delivered_at BIGINT NULL,
        PRIMARY KEY(message_id), UNIQUE KEY uq_sf_outbox_transition(operation_id,transition_generation),
        KEY ix_sf_outbox_delivery(delivery_state,created_at,message_id),
        CONSTRAINT ck_sf_outbox_facts CHECK (message_id<>0x00000000000000000000000000000000
            AND transition_generation BETWEEN 1 AND 18446744073709551614
            AND notice_kind IN ('PREPARE','PUBLISHED','ABORT')
            AND lease_generation<=18446744073709551614
            AND OCTET_LENGTH(wire_bytes) BETWEEN 1 AND 20000
            AND wire_sha256<>0x0000000000000000000000000000000000000000000000000000000000000000
            AND created_at>0),
        CONSTRAINT ck_sf_outbox_state CHECK ((delivery_state IN ('PENDING','SENDING','IN_DOUBT','QUARANTINED') AND delivered_at IS NULL)
            OR (delivery_state='DELIVERED' AND delivered_at IS NOT NULL AND delivered_at>=created_at)),
        CONSTRAINT ck_sf_outbox_lease CHECK (
            (delivery_state='SENDING' AND lease_owner IS NOT NULL AND lease_token IS NOT NULL
                AND lease_owner<>0x00000000000000000000000000000000
                AND lease_token<>0x00000000000000000000000000000000
                AND lease_generation>0 AND lease_until IS NOT NULL AND lease_until>created_at)
            OR (delivery_state IN ('PENDING','DELIVERED','IN_DOUBT','QUARANTINED') AND lease_owner IS NULL
                AND lease_token IS NULL AND lease_until IS NULL)),
        CONSTRAINT fk_sf_outbox_barrier FOREIGN KEY(operation_id)
            REFERENCES unified_auth_sf_barrier(operation_id) ON UPDATE RESTRICT ON DELETE RESTRICT
    ) ENGINE=InnoDB;

-- Current-instance recovery evidence. Never part of the original APPLIED history.
CREATE TABLE unified_auth_gf_replacement_receipt (
    batch_id BINARY(16) NOT NULL,
    node_id BINARY(16) NOT NULL,
    node_generation BIGINT UNSIGNED NOT NULL,
    incarnation_id BINARY(16) NOT NULL,
    reconciled_digest BINARY(32) NOT NULL,
    signature BINARY(64) NOT NULL,
    recorded_at BIGINT NOT NULL,
    PRIMARY KEY(batch_id,node_id,node_generation),
    CONSTRAINT ck_gf_replacement_generation CHECK (node_generation > 0 AND recorded_at > 0)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_user_mfa (
    user_id BINARY(16) NOT NULL PRIMARY KEY,
    generation BIGINT UNSIGNED NOT NULL,
    encrypted_secret VARBINARY(512) NULL,
    last_counter BIGINT NULL,
    recovery_hashes JSON NOT NULL,
    failures INT UNSIGNED NOT NULL DEFAULT 0,
    locked_until BIGINT NULL,
    CHECK (generation > 0),
    CHECK (JSON_TYPE(recovery_hashes)='ARRAY' AND JSON_LENGTH(recovery_hashes)<=16),
    FOREIGN KEY (user_id) REFERENCES memory_user(user_id)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_mfa_attempt (
    operation_id BINARY(16) NOT NULL PRIMARY KEY,
    user_id BINARY(16) NOT NULL,
    credential_id BINARY(16) NOT NULL,
    credential_generation BIGINT UNSIGNED NOT NULL,
    factor_generation BIGINT UNSIGNED NOT NULL,
    family_id BINARY(16) NULL,
    outcome VARBINARY(16) NOT NULL,
    attempted_at BIGINT NOT NULL,
    UNIQUE KEY uq_mfa_family(family_id),
    CHECK ((family_id IS NULL AND outcome='DENIED') OR
           (family_id IS NOT NULL AND outcome IN ('TOTP','RECOVERY'))),
    FOREIGN KEY (family_id,user_id) REFERENCES unified_auth_session_family(family_id,user_id),
    FOREIGN KEY (credential_id,user_id) REFERENCES unified_auth_credential(credential_id,user_id)
) ENGINE=InnoDB;

CREATE TABLE unified_auth_mfa_enrollment (
    user_id BINARY(16) NOT NULL PRIMARY KEY,
    session_id BINARY(16) NOT NULL,
    operation_id BINARY(16) NOT NULL UNIQUE,
    action_code VARBINARY(16) NOT NULL,
    encrypted_secret VARBINARY(512) NULL,
    recovery_hashes JSON NOT NULL,
    expires_at BIGINT NOT NULL,
    CHECK (action_code IN ('enable','regenerate')),
    CHECK (JSON_TYPE(recovery_hashes)='ARRAY' AND JSON_LENGTH(recovery_hashes) IN (9,10)),
    FOREIGN KEY (user_id) REFERENCES memory_user(user_id),
    FOREIGN KEY (session_id) REFERENCES unified_auth_session(session_id)
) ENGINE=InnoDB;

-- Ordered object identifiers for incremental installation after a committed creation.
-- Slot zero serializes creation commits. Positive slots contain only object
-- identifiers for a contiguous revision, never authorization decisions.
CREATE TABLE unified_auth_replica_inventory (
    slot BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    revision BIGINT UNSIGNED NOT NULL,
    kind TINYINT UNSIGNED NOT NULL,
    object_id BINARY(16) NULL,
    identity_id BINARY(16) NULL,
    CONSTRAINT ck_replica_inventory CHECK (revision > 0 AND (
        (slot = 0 AND kind = 0 AND object_id IS NULL AND identity_id IS NULL)
        OR (slot = revision AND object_id IS NOT NULL AND
            ((kind = 1 AND identity_id IS NOT NULL) OR (kind IN (4,5) AND identity_id IS NULL)))
    ))
) ENGINE=InnoDB;

-- Cold generation evidence. This append-only relation never authorizes a request.
CREATE TABLE unified_auth_generation_archive (
    cluster_id BINARY(32) NOT NULL,
    message_id BINARY(32) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    proposal BINARY(32) NOT NULL,
    phase VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    control_position BIGINT UNSIGNED NOT NULL,
    part_no INT UNSIGNED NOT NULL,
    content_digest BINARY(32) NOT NULL,
    signed_frame MEDIUMBLOB NOT NULL,
    PRIMARY KEY (cluster_id, message_id),
    UNIQUE KEY generation_fact (cluster_id, operation_id, proposal, phase, control_position, part_no),
    CONSTRAINT generation_frame_length CHECK (OCTET_LENGTH(signed_frame) BETWEEN 1 AND 1048576)
) ENGINE=InnoDB;
