-- Current schema for one SDK business host claim namespace.
-- The companion initializer creates one control row for the configured app.

CREATE TABLE sdk_host_claim_control (
    singleton_id TINYINT UNSIGNED NOT NULL,
    app_id VARBINARY(64) NOT NULL,
    server_uuid VARBINARY(64) NOT NULL,
    database_name VARBINARY(64) NOT NULL,
    claim_count INT UNSIGNED NOT NULL,
    PRIMARY KEY (singleton_id),
    CONSTRAINT ck_sdk_host_claim_control_singleton CHECK (singleton_id = 1),
    CONSTRAINT ck_sdk_host_claim_control_values CHECK (
        OCTET_LENGTH(app_id) BETWEEN 1 AND 64
        AND OCTET_LENGTH(server_uuid) BETWEEN 1 AND 64
        AND OCTET_LENGTH(database_name) BETWEEN 1 AND 64
    )
) ENGINE=InnoDB;

CREATE TABLE sdk_host_claim (
    operation_id VARBINARY(64) NOT NULL,
    operation_digest BINARY(32) NOT NULL,
    request_digest BINARY(32) NOT NULL,
    recorded_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id),
    CONSTRAINT ck_sdk_host_claim_values CHECK (
        OCTET_LENGTH(operation_id) BETWEEN 1 AND 64
        AND operation_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000
        AND request_digest <> 0x0000000000000000000000000000000000000000000000000000000000000000
        AND recorded_at > 0
    )
) ENGINE=InnoDB;
