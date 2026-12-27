-- Install only in an independently durable MySQL instance, never in the
-- protected source instance. Provisioning and trusted genesis are separate.
CREATE TABLE unified_witness_head (
    source_authority BINARY(32) NOT NULL,
    generation BIGINT UNSIGNED NOT NULL,
    source_commitment BINARY(32) NOT NULL,
    keyset_commitment BINARY(32) NOT NULL,
    root_schedule_commitment BINARY(32) NOT NULL,
    committed_operation BINARY(16) NULL,
    pending_operation BINARY(16) NULL,
    PRIMARY KEY (source_authority),
    CONSTRAINT ck_witness_head_generation CHECK (generation > 0 AND generation < 18446744073709551615
        AND ((generation = 1 AND committed_operation IS NULL) OR (generation > 1 AND committed_operation IS NOT NULL))),
    CONSTRAINT ck_witness_head_hashes CHECK (source_authority <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND source_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND keyset_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000'
        AND root_schedule_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000')
) ENGINE=InnoDB;

CREATE TABLE unified_witness_transition (
    source_authority BINARY(32) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    previous_generation BIGINT UNSIGNED NOT NULL,
    previous_source BINARY(32) NOT NULL,
    previous_keyset BINARY(32) NOT NULL,
    mutation_digest BINARY(32) NOT NULL,
    next_generation BIGINT UNSIGNED NOT NULL,
    next_source BINARY(32) NOT NULL,
    next_keyset BINARY(32) NOT NULL,
    next_root_schedule_commitment BINARY(32) NOT NULL,
    transition_signature BINARY(64) NOT NULL,
    completion_signature BINARY(64) NULL,
    state VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (source_authority, operation_id),
    UNIQUE KEY uq_witness_transition_generation (source_authority, next_generation),
    CONSTRAINT fk_witness_transition_head FOREIGN KEY (source_authority)
        REFERENCES unified_witness_head (source_authority) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ck_witness_transition_generation CHECK (previous_generation > 0
        AND next_generation < 18446744073709551615 AND next_generation = previous_generation + 1),
    CONSTRAINT ck_witness_transition_root_pin CHECK (next_root_schedule_commitment <> X'0000000000000000000000000000000000000000000000000000000000000000'),
    CONSTRAINT ck_witness_transition_state CHECK ((state = 'PENDING' AND completion_signature IS NULL)
        OR (state = 'COMMITTED' AND completion_signature IS NOT NULL))
) ENGINE=InnoDB;

-- Historical manifests remain immutable; the current trusted commitment is
-- selected by the separately updated witness head.
CREATE TABLE unified_witness_keyset (
    source_authority BINARY(32) NOT NULL,
    commitment BINARY(32) NOT NULL,
    key_count SMALLINT UNSIGNED NOT NULL,
    PRIMARY KEY (source_authority, commitment),
    CONSTRAINT fk_witness_keyset_head FOREIGN KEY (source_authority)
        REFERENCES unified_witness_head (source_authority) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ck_witness_key_count CHECK (key_count BETWEEN 1 AND 64)
) ENGINE=InnoDB;

CREATE TABLE unified_witness_key (
    source_authority BINARY(32) NOT NULL,
    keyset_commitment BINARY(32) NOT NULL,
    key_id BINARY(32) NOT NULL,
    public_key BINARY(32) NOT NULL,
    key_status VARCHAR(12) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    first_epoch BIGINT UNSIGNED NULL,
    last_epoch BIGINT UNSIGNED NULL,
    PRIMARY KEY (source_authority, keyset_commitment, key_id),
    CONSTRAINT fk_witness_key_set FOREIGN KEY (source_authority, keyset_commitment)
        REFERENCES unified_witness_keyset (source_authority, commitment) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ck_witness_key_status CHECK (
        (key_status = 'ACTIVE' AND first_epoch > 0 AND last_epoch IS NULL)
        OR (key_status = 'RETIRED' AND first_epoch > 0 AND last_epoch >= first_epoch)
        OR (key_status = 'COMPROMISED' AND first_epoch IS NULL AND last_epoch IS NULL)
    )
) ENGINE=InnoDB;

-- Independent cold commitments. These receipts cannot grant membership.
CREATE TABLE unified_auth_generation_witness (
    cluster_id BINARY(32) NOT NULL,
    message_id BINARY(32) NOT NULL,
    operation_id BINARY(16) NOT NULL,
    content_digest BINARY(32) NOT NULL,
    PRIMARY KEY (cluster_id, message_id)
) ENGINE=InnoDB;
