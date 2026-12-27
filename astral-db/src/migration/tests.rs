use super::*;

fn normalize_schema_source_default_contracts() -> bool {
    [
        (Some("unix_timestamp()"), Some("(UNIX_TIMESTAMP())")),
        (Some("(current_timestamp(6))"), Some("CURRENT_TIMESTAMP(6)")),
        (Some("CURRENT_TIMESTAMP(6)"), Some("CURRENT_TIMESTAMP(6)")),
        (None, None),
    ]
    .into_iter()
    .all(|(actual, expected)| column_default_matches(actual, expected))
}

#[test]
fn trustgraph_runtime_contracts_match_exact_baseline_and_source_metadata() {
    assert_eq!(TRUSTGRAPH_RUNTIME_TABLES.len(), 3);
    assert_eq!(TRUSTGRAPH_BASELINE_COLUMN_CONTRACT.len(), 31);
    assert_eq!(TRUSTGRAPH_SOURCE_COLUMN_CONTRACT.len(), 31);
    assert_eq!(TRUSTGRAPH_BASELINE_INDEXES.len(), 10);
    assert_eq!(TRUSTGRAPH_BASELINE_READY_INDEXES.len(), 11);
    assert_eq!(TRUSTGRAPH_SOURCE_INDEXES.len(), 9);
    assert_eq!(TRUSTGRAPH_SOURCE_FOREIGN_KEYS.len(), 1);

    let baseline_status = TRUSTGRAPH_BASELINE_COLUMN_CONTRACT
        .iter()
        .find(|column| column.table == "sod_policy" && column.name == "status")
        .expect("baseline status contract");
    assert_eq!(
        (
            baseline_status.column_type,
            baseline_status.not_null,
            baseline_status.default,
            baseline_status.collation
        ),
        (
            "VARCHAR(16)",
            false,
            Some("ACTIVE"),
            Some(MYSQL_SCHEMA_COLLATION)
        )
    );
    let source_status = TRUSTGRAPH_SOURCE_COLUMN_CONTRACT
        .iter()
        .find(|column| column.table == "sod_policy" && column.name == "status")
        .expect("source status contract");
    assert_eq!(
        (
            source_status.column_type,
            source_status.not_null,
            source_status.default,
            source_status.collation
        ),
        (
            "VARCHAR(16)",
            true,
            Some("ACTIVE"),
            Some(MYSQL_SCHEMA_COLLATION)
        )
    );

    assert!(TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| { *index == "uk_policy_name" }));
    assert!(TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| { *index == "idx_conflict_type" }));
    assert!(TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| { *index == "idx_policy" }));
    assert!(TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| { *index == "idx_card" }));
    assert!(TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| { *index == "idx_user" }));
    assert!(!TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sod_type" || *index == "idx_sv_policy"));
    assert!(!TRUSTGRAPH_BASELINE_READY_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sod_type" || *index == "idx_sv_policy"));
    assert_eq!(
        TRUSTGRAPH_BASELINE_READY_INDEXES.len(),
        TRUSTGRAPH_BASELINE_INDEXES.len() + 1
    );
    assert!(TRUSTGRAPH_BASELINE_READY_INDEXES
        .iter()
        .any(|(_, index, columns, unique)| {
            *index == "idx_sod_status" && columns == &["status"] && !*unique
        }));

    assert!(TRUSTGRAPH_SOURCE_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sod_type"));
    assert!(TRUSTGRAPH_SOURCE_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sv_policy"));
    assert_eq!(
        TRUSTGRAPH_SOURCE_FOREIGN_KEYS[0],
        (
            "sod_violation",
            "fk_sod_violation_policy",
            "policy_id",
            "sod_policy",
            "policy_id",
            "CASCADE"
        )
    );
}

#[test]
fn trustgraph_baseline_repair_does_not_require_alias_indexes_or_foreign_key() {
    assert!(!TRUSTGRAPH_BASELINE_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sod_status"));
    assert!(TRUSTGRAPH_BASELINE_READY_INDEXES
        .iter()
        .any(|(_, index, _, _)| *index == "idx_sod_status"));
    assert!(TRUSTGRAPH_SOURCE_FOREIGN_KEYS
        .iter()
        .any(|(_, _, _, _, _, rule)| { *rule == "CASCADE" }));
    assert!(SCHEMA_FOREIGN_KEY_LIST_SQL.contains("REFERENCED_TABLE_NAME"));
    assert!(TRUSTGRAPH_BASELINE_RUNTIME_NULLS_SQL.contains("status IS NULL"));
    assert!(TRUSTGRAPH_BASELINE_RUNTIME_NULLS_SQL.contains("policy_name IS NULL"));
    assert!(TRUSTGRAPH_BASELINE_RUNTIME_NULLS_SQL.contains("card_id IS NULL"));
}

#[test]
fn historical_column_matching_is_fail_closed_for_type_or_position_drift() {
    let expected = &AUTH_FAMILY_SESSION_COLUMNS[0];
    let expected_metadata = HistoricalColumnMetadata {
        column_type: expected.column_type.into(),
        nullable: "NO".into(),
        default: expected.default.map(Into::into),
        charset: Some(MYSQL_SCHEMA_CHARSET.into()),
        collation: Some(MYSQL_MIGRATION_COLLATION.into()),
        after: expected.after.into(),
        position_deferred: false,
        position_matches: true,
    };
    assert_eq!(
        historical_column_action(Some(&expected_metadata), expected),
        HistoricalColumnAction::Skip
    );
    assert_eq!(
        historical_column_action(None, expected),
        HistoricalColumnAction::Add
    );
    assert_eq!(
        historical_column_action(
            Some(&HistoricalColumnMetadata {
                after: "status".into(),
                ..expected_metadata.clone()
            }),
            expected
        ),
        HistoricalColumnAction::Fail
    );
    assert_eq!(
        historical_column_action(
            Some(&HistoricalColumnMetadata {
                column_type: "VARCHAR(255)".into(),
                ..expected_metadata.clone()
            }),
            expected
        ),
        HistoricalColumnAction::Fail
    );
}

#[test]
fn column_default_normalization_accepts_mysql_expression_parentheses_only() {
    assert!(column_default_matches(
        Some("UNIX_TIMESTAMP()"),
        Some("(UNIX_TIMESTAMP())")
    ));
    assert!(column_default_matches(
        Some("(UNIX_TIMESTAMP())"),
        Some("UNIX_TIMESTAMP()")
    ));
    assert!(column_default_matches(
        Some("CURRENT_TIMESTAMP(6)"),
        Some("(CURRENT_TIMESTAMP(6))")
    ));
    assert!(column_default_matches(
        Some("(CURRENT_TIMESTAMP(6))"),
        Some("CURRENT_TIMESTAMP(6)")
    ));
    assert!(column_default_matches(
        Some("CURRENT_TIMESTAMP(6)"),
        Some("CURRENT_TIMESTAMP(6)")
    ));
    assert!(!column_default_matches(
        Some("CURRENT_TIMESTAMP(3)"),
        Some("CURRENT_TIMESTAMP(6)")
    ));
    assert!(!column_default_matches(Some("0"), Some("UNIX_TIMESTAMP()")));
    assert!(normalize_schema_source_default_contracts());
}

#[test]
fn index_metadata_verification_preserves_exact_shape_and_uniqueness() {
    assert!(SCHEMA_INDEX_STATS_SQL.contains("MIN(NON_UNIQUE)"));
    assert!(SCHEMA_INDEX_STATS_SQL.contains("MAX(NON_UNIQUE)"));
    assert!(SCHEMA_INDEX_COLUMN_EXISTS_SQL.contains("SEQ_IN_INDEX = ?"));
    assert!(SCHEMA_INDEX_COLUMN_EXISTS_SQL.contains("CAST(COLUMN_NAME AS BINARY)"));
}

#[test]
fn metadata_bytes_decode_fail_closed_and_historical_contract_checks_charset() {
    assert!(metadata_text("COLUMN_TYPE", b"VARCHAR(32)", "t", "c").is_ok());
    assert!(metadata_text("COLUMN_TYPE", &[0xff], "t", "c").is_err());
    assert!(AUTH_FAMILY_SESSION_COLUMNS[0].charset.is_some());
    assert!(AUTH_FAMILY_SESSION_COLUMNS[0].collation.is_some());
    assert!(AUTH_FAMILY_SESSION_COLUMNS[1].charset.is_none());
    assert!(AUTH_FAMILY_SESSION_COLUMNS[1].collation.is_none());
}

#[test]
fn incremental_projection_archive_contract_covers_required_safety_fields() {
    for table in INCREMENTAL_PROJECTION_ARCHIVE_TABLES {
        assert!(INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
            .iter()
            .any(|column| column.table == *table));
    }
    for (table, column) in [
        ("authorization_grant_revision", "tenant_id"),
        ("authorization_grant_revision", "grant_id"),
        ("authorization_grant_revision", "revision_no"),
        ("authorization_grant_revision", "is_tombstone"),
        ("authorization_delta_event", "event_id"),
        ("authorization_delta_event", "base_version"),
        ("authorization_delta_event", "target_version"),
        ("authorization_delta_event", "before_digest"),
        ("authorization_delta_event", "lease_token_hash"),
        ("authorization_impact_plan", "target_generation"),
        ("authorization_projection_manifest", "manifest_digest"),
        ("authorization_projection_segment", "content_digest"),
        (
            "authorization_projection_manifest_segment",
            "segment_ordinal",
        ),
        ("authorization_projection_current", "current_generation"),
        ("authorization_archive_outbox", "operation_id"),
        ("authorization_archive_manifest", "archive_digest"),
    ] {
        assert!(INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
            .iter()
            .any(|expected| expected.table == table && expected.name == column));
    }
    for expected in INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS {
        assert!(schema_column_contract_matches(
            expected.name,
            expected.column_type,
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
    }
}

#[test]
fn cross_city_schema_contract_covers_required_safety_fields() {
    for table in CROSS_CITY_SCHEMA_TABLES {
        assert!(CROSS_CITY_SCHEMA_COLUMN_CONTRACTS
            .iter()
            .any(|column| column.table == *table));
    }
    for (table, column) in [
        ("authorization_cross_city_operation", "operation_id"),
        ("authorization_cross_city_operation", "scope_digest"),
        ("authorization_cross_city_operation", "request_digest"),
        ("authorization_cross_city_operation", "mutation_digest"),
        ("authorization_cross_city_operation", "base_frontier_digest"),
        ("authorization_cross_city_operation", "target_generation"),
        ("authorization_cross_city_operation", "target_revoke_fence"),
        ("authorization_cross_city_operation", "proposal_digest"),
        ("authorization_cross_city_operation", "coordinator_epoch"),
        ("authorization_cross_city_operation", "agreement_digest"),
        ("authorization_cross_city_operation", "expires_at"),
        ("authorization_cross_city_vote", "decision"),
        ("authorization_cross_city_vote", "node_epoch"),
        ("authorization_cross_city_vote", "proposal_digest"),
        ("authorization_cross_city_vote", "frontier_digest"),
        ("authorization_cross_city_vote", "mutation_digest"),
        ("authorization_cross_city_vote", "evidence_digest"),
        ("authorization_cross_city_vote", "nonce"),
        ("authorization_cross_city_vote", "signature"),
        ("authorization_cross_city_vote", "expires_at"),
        ("authorization_cross_city_city_state", "phase"),
        ("authorization_cross_city_city_state", "local_base_digest"),
        ("authorization_cross_city_city_state", "commit_digest"),
        ("authorization_cross_city_city_state", "pointer_digest"),
        ("authorization_cross_city_city_state", "certificate_digest"),
        ("authorization_cross_city_city_state", "lease_owner"),
        ("authorization_cross_city_city_state", "lease_token_hash"),
        ("authorization_cross_city_city_state", "lease_expires_at"),
        ("authorization_cross_city_gate", "tenant_id"),
        ("authorization_cross_city_gate", "aggregate_type"),
        ("authorization_cross_city_gate", "aggregate_id"),
        ("authorization_cross_city_gate", "operation_id"),
        ("authorization_cross_city_gate", "certificate_digest"),
        ("authorization_cross_city_gate", "target_generation"),
        ("authorization_cross_city_gate", "revoke_fence"),
        ("authorization_cross_city_gate", "state"),
        ("authorization_cross_city_gate", "content_hash"),
        ("authorization_cross_city_outbox", "message_id"),
        ("authorization_cross_city_outbox", "source_city_id"),
        ("authorization_cross_city_outbox", "destination_city_id"),
        ("authorization_cross_city_outbox", "payload_digest"),
        ("authorization_cross_city_outbox", "payload"),
        ("authorization_cross_city_outbox", "status"),
        ("authorization_cross_city_outbox", "attempts"),
        ("authorization_cross_city_outbox", "lease_token_hash"),
        ("authorization_cross_city_inbox", "message_id"),
        ("authorization_cross_city_inbox", "payload_digest"),
        ("authorization_cross_city_inbox", "status"),
        ("authorization_cross_city_inbox", "attempts"),
        ("authorization_cross_city_inbox", "lease_token_hash"),
        ("authorization_cross_city_inbox", "received_at"),
        ("authorization_cross_city_inbox", "processed_at"),
    ] {
        assert!(
            CROSS_CITY_SCHEMA_COLUMN_CONTRACTS
                .iter()
                .any(|expected| expected.table == table && expected.name == column),
            "cross-city column contract must cover {table}.{column}"
        );
    }
    // Scope uniqueness, per-node vote uniqueness, per-city state
    // uniqueness, and the lease-scan indexes are the schema-level durable
    // guarantees the repository relies on.
    for (table, index) in [
        ("authorization_cross_city_vote", "uk_accv_node"),
        ("authorization_cross_city_vote", "uk_accv_nonce"),
        (
            "authorization_cross_city_city_state",
            "uk_accc_operation_city",
        ),
        ("authorization_cross_city_gate", "uk_accg_scope"),
        ("authorization_cross_city_outbox", "idx_accob_lease"),
        ("authorization_cross_city_outbox", "idx_accob_source"),
        ("authorization_cross_city_outbox", "idx_accob_destination"),
        ("authorization_cross_city_inbox", "idx_accib_lease"),
    ] {
        assert!(
            CROSS_CITY_SCHEMA_INDEXES
                .iter()
                .any(
                    |(index_table, index_name, _, _)| *index_table == table && *index_name == index
                ),
            "cross-city index contract must cover {table}.{index}"
        );
    }
    // Fail-closed defaults: a gate is BLOCKED, an operation PROPOSED, work
    // items PENDING, and a recorded decision never carries an implicit
    // default; every digest column is BINARY(32).
    for expected in CROSS_CITY_SCHEMA_COLUMN_CONTRACTS {
        if expected.table == "authorization_cross_city_gate" && expected.name == "state" {
            assert_eq!(expected.default, Some("BLOCKED"));
        }
        if expected.table == "authorization_cross_city_operation" && expected.name == "state" {
            assert_eq!(expected.default, Some("PROPOSED"));
        }
        if expected.name == "status" {
            assert_eq!(expected.default, Some("PENDING"));
        }
        if expected.name == "decision" {
            assert_eq!(expected.default, None);
        }
        if expected.name.ends_with("_digest") || expected.name == "content_hash" {
            assert_eq!(
                expected.column_type, "BINARY(32)",
                "digest columns must store raw SHA-256 bytes: {}.{}",
                expected.table, expected.name
            );
        }
        if expected.name == "lease_token_hash" {
            assert_eq!(expected.column_type, "BINARY(32)");
        }
    }
}

#[test]
fn resolved_runtime_contract_layers_lineage_columns_after_creator_tail() {
    let mut affected_tables = std::collections::BTreeSet::new();
    let mut invalidation_tables = std::collections::BTreeSet::new();
    for expected in AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS {
        affected_tables.insert(expected.table);
        // Self-consistency: each contract accepts exactly its own spec and
        // refuses any type/null/default/charset drift.
        assert!(schema_column_contract_matches(
            expected.name,
            expected.column_type,
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
        assert!(!schema_column_contract_matches(
            expected.name,
            match expected.column_type {
                "BIGINT" => "BIGINT UNSIGNED",
                other => other,
            },
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
    }
    assert_eq!(affected_tables.len(), 4);
    for expected in DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_COLUMN_CONTRACTS {
        invalidation_tables.insert(expected.table);
        assert!(schema_column_contract_matches(
            expected.name,
            expected.column_type,
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
        assert!(!schema_column_contract_matches(
            expected.name,
            "TINYINT UNSIGNED",
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
    }
    assert_eq!(
        invalidation_tables,
        ["authorization_delta_event"].into_iter().collect()
    );

    for table in INCREMENTAL_PROJECTION_ARCHIVE_TABLES {
        let base: Vec<SchemaColumnContract> = INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
            .iter()
            .filter(|expected| expected.table == *table)
            .copied()
            .collect();
        let resolved = incremental_projection_resolved_column_contract(table, &base);
        let declared_tail: Vec<SchemaColumnContract> =
            AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS
                .iter()
                .chain(DELTA_EVENT_PUBLISHED_EVIDENCE_INVALIDATION_COLUMN_CONTRACTS.iter())
                .chain(PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS.iter())
                .chain(AUTHORIZATION_PROJECTION_MANIFEST_V3_COLUMN_CONTRACTS.iter())
                .filter(|expected| expected.table == *table)
                .copied()
                .collect();

        // Creator block is preserved element-wise at the head.
        assert_eq!(&resolved[..base.len()], base.as_slice());
        if !affected_tables.contains(*table) && !invalidation_tables.contains(*table) {
            assert!(
                declared_tail.is_empty(),
                "{table} must not declare additive tail columns"
            );
        }
        assert_eq!(resolved[base.len()..].len(), declared_tail.len());
        for (position, expected) in declared_tail.iter().enumerate() {
            assert_eq!(resolved[base.len() + position], *expected);
        }
        // Declared order inside the manifest table keeps parent before the
        // fence so byte-for-byte replay checks have a stable layout.
        if *table == "authorization_projection_manifest" {
            assert_eq!(declared_tail.len(), 4);
            assert_eq!(declared_tail[0].name, "parent_manifest_id");
            assert_eq!(declared_tail[1].name, "revoke_fence");
            assert_eq!(declared_tail[2].name, "manifest_digest_version");
            assert_eq!(declared_tail[3].name, "sealed_at");
        }
        if *table == "authorization_delta_event" {
            assert_eq!(declared_tail.len(), 6);
            assert_eq!(declared_tail[0].name, "invalidates_published_evidence");
            assert_eq!(
                &declared_tail[1..],
                PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS
            );
        }
    }

    // Shared BIGINT fence contracts line up with the SQL defaults.
    for expected in AUTHORIZATION_PROJECTION_LINEAGE_FENCE_COLUMN_CONTRACTS {
        assert_eq!(expected.column_type, "BIGINT");
        assert!(expected.charset.is_none());
        assert!(expected.collation.is_none());
        match (expected.name, expected.not_null, expected.default) {
            ("parent_manifest_id", false, None) => {}
            (_, true, Some("0")) => {}
            other => panic!("unexpected lineage contract entry: {other:?}"),
        }
    }
}

#[test]
fn owned_execution_archive_tail_is_exact_and_history_gated() {
    let table = "authorization_delta_event";
    let base: Vec<SchemaColumnContract> = INCREMENTAL_PROJECTION_ARCHIVE_COLUMN_CONTRACTS
        .iter()
        .filter(|expected| expected.table == table)
        .copied()
        .collect();
    let resolved = incremental_projection_resolved_column_contract(table, &base);
    let names: Vec<String> = resolved
        .iter()
        .map(|column| column.name.to_owned())
        .collect();
    let old_tail_len = base.len() + 1;
    for present in old_tail_len..=names.len() {
        assert!(validate_resolved_archive_column_order(
            table,
            &base,
            &names[..present],
            Some(true),
            Some(true),
            Some(false),
            Some(false)
        )
        .is_ok());
        assert_eq!(
            validate_resolved_archive_column_order(
                table,
                &base,
                &names[..present],
                Some(true),
                Some(true),
                Some(true),
                Some(false)
            )
            .is_ok(),
            present == names.len()
        );
    }
    assert!(validate_resolved_archive_column_order(
        table,
        &base,
        &names[..base.len()],
        Some(true),
        Some(true),
        Some(false),
        Some(false)
    )
    .is_err());
    let mut reordered = names.clone();
    reordered.swap(old_tail_len, old_tail_len + 1);
    assert!(validate_resolved_archive_column_order(
        table,
        &base,
        &reordered,
        Some(true),
        Some(true),
        Some(true),
        Some(false)
    )
    .is_err());
    let mut unknown = names.clone();
    unknown.push("unknown_execution_column".to_owned());
    assert!(validate_resolved_archive_column_order(
        table,
        &base,
        &unknown,
        Some(true),
        Some(true),
        Some(true),
        Some(false)
    )
    .is_err());
    for expected in PROJECTION_OWNED_EXECUTION_DELTA_COLUMN_CONTRACTS {
        assert!(schema_column_contract_matches(
            expected.name,
            expected.column_type,
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
        assert!(!schema_column_contract_matches(
            expected.name,
            "VARCHAR(32)",
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
    }
}

#[test]
fn monitor_schema_state_rejects_partial_creator_artifacts() {
    assert_eq!(
        classify_monitor_schema_state(0),
        MonitorSchemaState::Missing
    );
    assert_eq!(
        classify_monitor_schema_state(1),
        MonitorSchemaState::Partial
    );
    assert_eq!(
        classify_monitor_schema_state(MONITOR_SCHEMA_TABLES.len() - 1),
        MonitorSchemaState::Partial
    );
    assert_eq!(
        classify_monitor_schema_state(MONITOR_SCHEMA_TABLES.len()),
        MonitorSchemaState::Complete
    );
    assert!(!MONITOR_SCHEMA_TABLES.is_empty());
}

#[test]
fn replay_lease_generation_contract_is_exact_and_unsigned() {
    let contract = AUDIT_QUARANTINE_REPLAY_LEASE_GENERATION_CONTRACT;
    assert_eq!(contract.table, "audit_quarantine");
    assert_eq!(contract.name, "replay_lease_generation");
    assert_eq!(contract.column_type, "BIGINT UNSIGNED");
    assert!(contract.not_null);
    assert_eq!(contract.default, Some("0"));
    assert!(contract.charset.is_none());
    assert!(contract.collation.is_none());

    assert!(schema_column_contract_matches(
        "replay_lease_generation",
        "BIGINT UNSIGNED",
        "NO",
        Some("0"),
        None,
        None,
        &contract,
    ));
}

#[test]
fn replay_lease_generation_contract_rejects_schema_drift() {
    let contract = AUDIT_QUARANTINE_REPLAY_LEASE_GENERATION_CONTRACT;
    let cases = [
        ("BIGINT", "NO", Some("0"), None, None),
        ("BIGINT UNSIGNED", "YES", Some("0"), None, None),
        ("BIGINT UNSIGNED", "NO", None, None, None),
        ("BIGINT UNSIGNED", "NO", Some("1"), None, None),
        ("BIGINT UNSIGNED", "NO", Some("0"), Some("utf8mb4"), None),
        (
            "BIGINT UNSIGNED",
            "NO",
            Some("0"),
            None,
            Some("utf8mb4_general_ci"),
        ),
    ];

    for (column_type, nullable, default, charset, collation) in cases {
        assert!(
            !schema_column_contract_matches(
                "replay_lease_generation",
                column_type,
                nullable,
                default,
                charset,
                collation,
                &contract,
            ),
            "schema drift must be rejected for type={column_type}, nullable={nullable}, default={default:?}, charset={charset:?}, collation={collation:?}"
        );
    }
    assert!(!schema_column_contract_matches(
        "wrong_name",
        "BIGINT UNSIGNED",
        "NO",
        Some("0"),
        None,
        None,
        &contract,
    ));
}

#[test]
fn rule_set_projection_generation_contract_rejects_schema_drift() {
    let contract = &RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT;
    assert_eq!(contract.table, "rule_set_snapshot");
    assert_eq!(contract.name, "projection_generation");
    assert_eq!(contract.column_type, "BIGINT");
    assert!(contract.not_null);
    assert_eq!(contract.default, Some("0"));
    assert!(contract.charset.is_none());
    assert!(contract.collation.is_none());
    assert!(schema_column_contract_matches(
        "projection_generation",
        "BIGINT",
        "NO",
        Some("0"),
        None,
        None,
        contract,
    ));
    for (column_type, nullable, default, charset, collation) in [
        ("BIGINT UNSIGNED", "NO", Some("0"), None, None),
        ("BIGINT", "YES", Some("0"), None, None),
        ("BIGINT", "NO", None, None, None),
        ("BIGINT", "NO", Some("1"), None, None),
        ("BIGINT", "NO", Some("0"), Some("utf8mb4"), None),
        ("BIGINT", "NO", Some("0"), None, Some("utf8mb4_general_ci")),
    ] {
        assert!(
            !schema_column_contract_matches(
                "projection_generation",
                column_type,
                nullable,
                default,
                charset,
                collation,
                contract,
            ),
            "schema drift must be rejected for type={column_type}, nullable={nullable}, default={default:?}, charset={charset:?}, collation={collation:?}"
        );
    }
}

#[test]
fn rule_set_projection_aliases_match_exact_shapes() {
    assert_eq!(
        schema_index_candidates("rule_set_snapshot", "uk_rule_set_snapshot"),
        vec!["uk_rule_set_snapshot", "uk_snapshot"]
    );
    assert_eq!(
        schema_index_candidates("authorization_projection_head", "uk_aph_aggregate"),
        vec![
            "uk_aph_aggregate",
            "uk_test_projection_head",
            "uk_projection_head",
        ]
    );
    assert_eq!(
        schema_index_candidates("authorization_projection_outbox", "idx_apob_pending"),
        vec!["idx_apob_pending", "idx_test_apob_pending"]
    );
    assert_eq!(
        schema_index_candidates("authorization_projection_outbox", "idx_apob_lease"),
        vec!["idx_apob_lease", "idx_test_apob_lease"]
    );
    assert_eq!(
        schema_index_candidates("authorization_projection_outbox", "idx_apob_aggregate"),
        vec!["idx_apob_aggregate", "idx_test_apob_aggregate"]
    );
    assert_eq!(
        schema_index_candidates("rule_set", "uk_rule_set_code"),
        vec!["uk_rule_set_code"]
    );
}
#[test]
fn ordered_column_batch_requires_exact_ordinals_and_metadata() {
    let table = "alert_rule";
    let expected = MONITOR_SCHEMA_COLUMN_CONTRACT;
    let rows: Vec<HistoricalColumnMetadataRow> = expected
        .iter()
        .filter(|column| column.table == table)
        .enumerate()
        .map(|(i, column)| {
            (
                column.name.as_bytes().to_vec(),
                column.column_type.as_bytes().to_vec(),
                if column.not_null {
                    b"NO".to_vec()
                } else {
                    b"YES".to_vec()
                },
                column.default.map(|s| s.as_bytes().to_vec()),
                column.charset.map(|s| s.as_bytes().to_vec()),
                column.collation.map(|s| s.as_bytes().to_vec()),
                (i + 1).to_string().into_bytes(),
            )
        })
        .collect();
    let matches = |rows| ordered_columns_match(table, rows, expected).unwrap();
    assert!(matches(rows.clone()));
    assert!(!matches(rows[1..].to_vec()));
    assert!(!matches(rows[..rows.len() - 1].to_vec()));
    let mut extra = rows.clone();
    extra.push(rows[0].clone());
    assert!(!matches(extra));
    let mut changed = rows.clone();
    changed[0].6 = b"2".to_vec();
    assert!(!matches(changed));
    let mut changed = rows.clone();
    changed[1].0.clone_from(&rows[0].0);
    assert!(!matches(changed));
    let mut changed = rows;
    changed[1].1 = b"VARBINARY(123)".to_vec();
    assert!(!matches(changed));
}

#[test]
fn monitor_schema_contract_covers_all_exact_metadata_and_rejects_drift() {
    assert_eq!(MONITOR_SCHEMA_TABLES.len(), 5);
    assert_eq!(
        include_str!("../../fresh-schema/monitor.sql")
            .lines()
            .filter(|line| line.starts_with("CREATE TABLE "))
            .count(),
        MONITOR_SCHEMA_TABLES.len()
    );
    assert_eq!(MONITOR_SCHEMA_COLUMN_CONTRACT.len(), 43);
    for table in MONITOR_SCHEMA_TABLES {
        let tenant = MONITOR_SCHEMA_COLUMN_CONTRACT
            .iter()
            .find(|c| c.table == *table && c.name == "tenant_id");
        if *table == "monitor_metric_snapshot" {
            assert!(tenant.is_none());
        } else {
            let column = tenant.expect("tenant-owned monitor table");
            assert!(column.not_null && column.default.is_none());
            assert!(MONITOR_SCHEMA_REPAIR_INDEXES
                .iter()
                .any(|(name, _, cols, _)| name == table && *cols == ["tenant_id", "id"]));
        }
    }
    for expected in MONITOR_SCHEMA_COLUMN_CONTRACT {
        assert!(schema_column_contract_matches(
            expected.name,
            expected.column_type,
            if expected.not_null { "NO" } else { "YES" },
            expected.default,
            expected.charset,
            expected.collation,
            expected,
        ));
    }

    let character_column = MONITOR_SCHEMA_COLUMN_CONTRACT
        .iter()
        .find(|column| column.table == "alert_rule" && column.name == "name")
        .expect("monitor character column contract");
    for (column_type, nullable, default, charset, collation) in [
        (
            "VARCHAR(128)",
            "NO",
            None,
            Some(MYSQL_SCHEMA_CHARSET),
            Some(MYSQL_SCHEMA_COLLATION),
        ),
        (
            "VARCHAR(255)",
            "YES",
            None,
            Some(MYSQL_SCHEMA_CHARSET),
            Some(MYSQL_SCHEMA_COLLATION),
        ),
        (
            "VARCHAR(255)",
            "NO",
            Some("drift"),
            Some(MYSQL_SCHEMA_CHARSET),
            Some(MYSQL_SCHEMA_COLLATION),
        ),
        (
            "VARCHAR(255)",
            "NO",
            None,
            Some(MYSQL_SCHEMA_CHARSET),
            Some("utf8mb4_general_ci"),
        ),
        (
            "VARCHAR(255)",
            "NO",
            None,
            Some("latin1"),
            Some("latin1_swedish_ci"),
        ),
    ] {
        assert!(!schema_column_contract_matches(
            character_column.name,
            column_type,
            nullable,
            default,
            charset,
            collation,
            character_column,
        ));
    }

    let numeric_column = MONITOR_SCHEMA_COLUMN_CONTRACT
        .iter()
        .find(|column| column.table == "alert_rule" && column.name == "threshold")
        .expect("monitor numeric column contract");
    assert!(!schema_column_contract_matches(
        numeric_column.name,
        "DOUBLE",
        "NO",
        None,
        Some(MYSQL_SCHEMA_CHARSET),
        Some(MYSQL_SCHEMA_COLLATION),
        numeric_column,
    ));
}

fn created_tables(sql: &str) -> Vec<String> {
    let sql = sql
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let words = sql
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    let mut names = Vec::new();
    for (index, pair) in words.windows(2).enumerate() {
        if pair == ["create", "table"] {
            let tail = &words[index + 2..];
            names.push(tail.strip_prefix(&["if", "not", "exists"]).unwrap_or(tail)[0].to_owned());
        }
    }
    names
}

#[test]
fn fresh_database_and_compose_share_only_current_tables() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!root.join("migrations").exists());
    assert!(!root.join("src/bin/astral-migrate.rs").exists());
    let compose = include_str!("../../../docker-compose.test.yml");
    let mounts: Vec<_> = compose
        .lines()
        .filter(|line| line.contains("/docker-entrypoint-initdb.d/"))
        .map(|line| {
            line.trim()
                .strip_prefix("- ./astral-db/fresh-schema/")
                .unwrap()
                .split_once(':')
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(
        mounts,
        [
            "unified_authorization.sql",
            "monitor.sql",
            "monitor_operation.sql"
        ]
    );
    let mut seen = HashSet::new();
    for file in mounts {
        for name in
            created_tables(&std::fs::read_to_string(root.join("fresh-schema").join(file)).unwrap())
        {
            assert!(seen.insert(name.clone()), "duplicate {name}");
            assert!(
                name.starts_with("unified_auth_")
                    || name.starts_with("memory_")
                    || matches!(
                        name.as_str(),
                        "alert_rule"
                            | "notification_channel"
                            | "monitor_alert_history"
                            | "monitor_activity_log"
                            | "monitor_metric_snapshot"
                            | "monitor_operation"
                            | "monitor_separation"
                    ),
                "{name}"
            );
        }
    }
    assert_eq!(seen.len(), 83);
    assert!(seen.contains("unified_auth_generation_archive"));
    assert!(!seen.contains("unified_auth_effect_cut"));
    for retired in [
        "unified_auth_partition_lease",
        "unified_auth_replica_admission",
        "unified_auth_replica_startup",
    ] {
        assert!(
            !seen.contains(retired),
            "retired coordination table {retired}"
        );
    }
    assert_eq!(
        seen.iter()
            .filter(|name| name.starts_with("memory_"))
            .count(),
        9
    );
}

#[test]
fn business_references_preserve_paused_domains_without_old_authority() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut names = created_tables(include_str!(
        "../../../Docs/sql/paused_business.sql.disabled"
    ));
    for file in std::fs::read_dir(root.join("historical-business")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "sql") {
            names.extend(created_tables(&std::fs::read_to_string(path).unwrap()));
        }
    }
    for required in [
        "user_mfa",
        "mfa_attempt_log",
        "org_scope_node",
        "org_scope_request",
        "org_scope_grant",
        "org_scope_mask",
        "permission_request",
        "permission_delegation",
        "delegation",
        "tenant_members",
        "chat_message",
        "learn_course",
    ] {
        assert!(
            names.iter().any(|name| name == required),
            "missing {required}"
        );
    }
    for name in names {
        assert!(
            !matches!(
                name.as_str(),
                "platform_user"
                    | "identity_card"
                    | "user_card"
                    | "tenant"
                    | "card_rule_set_ref"
                    | "auth_device_session"
                    | "auth_token_family"
                    | "user_local_credential"
                    | "identity_global_admin"
                    | "authorization_grant_revision"
                    | "authorization_delta_event"
            ),
            "{name}"
        );
        for prefix in [
            "authorization_projection_",
            "authorization_archive_",
            "authorization_impact_",
            "auth_session_",
            "rule_set",
            "permission_rule",
        ] {
            assert!(
                !name.starts_with(prefix)
                    || matches!(
                        name.as_str(),
                        "permission_rule_audit_log" | "rule_set_audit_log"
                    ),
                "{name}"
            );
        }
    }
}

#[test]
fn runtime_schema_always_requires_owned_execution_contract() {
    let production = include_str!("../migration.rs")
        .split("#[cfg(test)]")
        .next()
        .expect("production migration runtime");
    let runtime = production
        .split("pub async fn validate_schema_contract")
        .nth(1)
        .and_then(|body| {
            body.split("async fn validate_decommissionable_snapshot_column_contracts")
                .next()
        })
        .expect("startup schema contract");
    assert!(runtime.contains("crate::validate_projection_owned_schema(pool)"));
    for removed in [
        "projection_execution_mode",
        "PROJECTION_OWNED_EXECUTION_VERSION",
    ] {
        assert!(
            !runtime.contains(removed),
            "owned schema cannot depend on {removed}"
        );
    }
}

#[test]
fn character_metadata_validation_requires_mysql8_collation_for_text_types() {
    let expected = &AUTH_FAMILY_SESSION_COLUMNS[0];
    assert!(validate_character_metadata(
        "VARCHAR(32)",
        Some(MYSQL_SCHEMA_CHARSET),
        Some(MYSQL_MIGRATION_COLLATION),
        expected
    ));

    for (charset, collation) in [
        (Some(MYSQL_SCHEMA_CHARSET), Some(MYSQL_SCHEMA_COLLATION)),
        (Some(MYSQL_SCHEMA_CHARSET), Some("utf8mb4_unknown_ci")),
        (Some(MYSQL_SCHEMA_CHARSET), None),
        (Some("binary"), Some("binary")),
    ] {
        assert!(!validate_character_metadata(
            "VARCHAR(32)",
            charset,
            collation,
            expected
        ));
    }
}

#[test]
fn non_character_metadata_requires_null_or_empty_names() {
    let expected = &AUTH_FAMILY_SESSION_COLUMNS[1];
    assert!(validate_character_metadata("BIGINT", None, None, expected));
    assert!(validate_character_metadata(
        "BIGINT",
        Some(""),
        Some(""),
        expected
    ));
    for (charset, collation) in [
        (Some(MYSQL_SCHEMA_CHARSET), None),
        (None, Some(MYSQL_MIGRATION_COLLATION)),
        (Some("binary"), Some("binary")),
        (Some("unknown"), Some("")),
    ] {
        assert!(!validate_character_metadata(
            "BIGINT", charset, collation, expected
        ));
    }
    assert!(!validate_character_metadata(
        "BINARY(32)",
        Some("binary"),
        None,
        expected
    ));
    assert!(!validate_character_metadata(
        "BLOB",
        None,
        Some("binary"),
        expected
    ));
}

#[test]
fn learn_system_role_schema_contract_is_explicit_and_non_inferential() {
    let creator = include_str!("../../historical-business/20260705000001_learn_missing_tables.sql");
    assert!(creator.contains("CREATE TABLE IF NOT EXISTS learn_assignment"));
    assert!(!creator.contains("system_role"));

    const LEARN_SYSTEM_ASSIGNMENT_MIGRATION_SQL: &str =
        include_str!("../../historical-business/20261003000005_learn_atomic_intents.sql");
    assert!(LEARN_SYSTEM_ASSIGNMENT_MIGRATION_SQL.contains(
        "system_role VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL DEFAULT NULL"
    ));
    assert!(LEARN_SYSTEM_ASSIGNMENT_MIGRATION_SQL.contains(
        "ADD UNIQUE KEY uk_learn_assignment_course_system_role (course_id, system_role)"
    ));
    assert!(!LEARN_SYSTEM_ASSIGNMENT_MIGRATION_SQL.contains("UPDATE learn_assignment"));
    assert!(!LEARN_SYSTEM_ASSIGNMENT_MIGRATION_SQL.contains("DELETE FROM learn_assignment"));
}

#[test]
fn metadata_verification_never_decodes_information_schema_names_as_strings() {
    for query in [
        SCHEMA_TABLE_EXISTS_SQL,
        SCHEMA_COLUMN_EXISTS_SQL,
        SCHEMA_INDEX_STATS_SQL,
        SCHEMA_INDEX_COLUMN_EXISTS_SQL,
        SCHEMA_TABLE_CONTRACT_SQL,
    ] {
        assert!(query.contains("COUNT("));
        assert!(query.contains("CAST("));
    }
    assert!(SCHEMA_COLUMN_METADATA_SQL.contains("CAST(COLUMN_NAME AS BINARY)"));
    assert!(SCHEMA_COLUMN_METADATA_SQL.contains("CAST(COLUMN_TYPE AS BINARY)"));
    assert!(SCHEMA_COLUMN_METADATA_SQL.contains("CAST(COLUMN_DEFAULT AS BINARY)"));
    assert!(!SCHEMA_TABLE_EXISTS_SQL.contains("SELECT TABLE_NAME"));
    assert!(!SCHEMA_COLUMN_EXISTS_SQL.contains("SELECT COLUMN_NAME"));
    assert!(!SCHEMA_INDEX_COLUMN_EXISTS_SQL.contains("SELECT COLUMN_NAME"));
    assert!(HISTORICAL_COLUMN_METADATA_SQL.contains("AS BINARY"));
    assert!(HISTORICAL_COLUMN_POSITION_SQL.contains("AS BINARY"));
}

#[test]
fn information_schema_numeric_metadata_uses_ordered_binary_bytes_and_strict_u64() {
    assert_eq!(
        metadata_u64(
            "ORDINAL_POSITION",
            b"18446744073709551615",
            "auth_device_session",
            "session_state"
        )
        .unwrap(),
        u64::MAX
    );
    for invalid in [b"".as_slice(), b"-1", b"1x", &[0xff]] {
        assert!(metadata_u64(
            "ORDINAL_POSITION",
            invalid,
            "auth_device_session",
            "session_state"
        )
        .is_err());
    }
    assert!(metadata_u64(
        "ORDINAL_POSITION",
        b"18446744073709551616",
        "auth_device_session",
        "session_state"
    )
    .is_err());

    assert_eq!(
        metadata_count(b"18446744073709551615".to_vec(), "count").unwrap(),
        u64::MAX
    );
    assert!(metadata_count(b"-1".to_vec(), "count").is_err());
    assert!(metadata_count(vec![0xff], "count").is_err());
    assert!(metadata_count(b"18446744073709551616".to_vec(), "count").is_err());

    assert!(HISTORICAL_COLUMN_METADATA_SQL.contains(
            "CAST(COLUMN_NAME AS BINARY), CAST(COLUMN_TYPE AS BINARY), CAST(IS_NULLABLE AS BINARY), CAST(COLUMN_DEFAULT AS BINARY), CAST(CHARACTER_SET_NAME AS BINARY), CAST(COLLATION_NAME AS BINARY), CAST(ORDINAL_POSITION AS BINARY)"
        ));
    assert!(HISTORICAL_COLUMN_POSITION_SQL.contains(
            "CAST(immediate_previous.COLUMN_NAME AS BINARY), CAST(immediate_previous.ORDINAL_POSITION AS BINARY), CAST(current_column.ORDINAL_POSITION AS BINARY), CAST(expected_previous.ORDINAL_POSITION AS BINARY)"
        ));
    for query in [
        SCHEMA_TABLE_EXISTS_SQL,
        SCHEMA_COLUMN_EXISTS_SQL,
        SCHEMA_INDEX_STATS_SQL,
        SCHEMA_INDEX_COLUMN_EXISTS_SQL,
        SCHEMA_TABLE_CONTRACT_SQL,
    ] {
        assert!(query.contains("CAST(COUNT(*) AS BINARY)"));
    }
    assert!(SCHEMA_INDEX_STATS_SQL.contains("CAST(MIN(NON_UNIQUE) AS BINARY)"));
    assert!(SCHEMA_INDEX_STATS_SQL.contains("CAST(MAX(NON_UNIQUE) AS BINARY)"));
    assert!(SCHEMA_INDEX_COLUMN_EXISTS_SQL.contains("SEQ_IN_INDEX = ?"));
}

#[test]
fn cross_city_table_validator_enforces_exact_whole_shape() {
    let source = include_str!("../migration.rs").replace("\r\n", "\n");
    let production = source
        .split("#[cfg(test)]")
        .next()
        .expect("test module must be separable");
    let validator = production
        .split("async fn validate_cross_city_table_contract")
        .nth(1)
        .and_then(|body| body.split("async fn ").next())
        .expect("cross-city table validator must exist");

    // Both exact whole-shape checks must run inside the validator, after
    // the per-column/per-index validation: exhaustive ordered columns and
    // exhaustive index shape, not just presence.
    let columns_check = validator
        .find("schema_columns_match(pool, &columns)")
        .expect("exact whole-shape column check must exist");
    let indexes_check = validator
        .find("schema_indexes_match(pool, &indexes)")
        .expect("exact whole-shape index check must exist");
    let per_column = validator
        .find("validate_schema_columns(pool, &columns)")
        .expect("per-column validation must exist");
    let per_index = validator
        .find("validate_indexes(pool, &indexes)")
        .expect("per-index validation must exist");
    assert!(per_column < columns_check);
    assert!(per_index < indexes_check);

    // Each failed shape check must fail closed with explicit drift
    // wording; the validator must carry no automatic repair path.
    for wording in [
        "extra column drift",
        "unexpected extra indexes",
        "refusing automatic ALTER/DROP",
    ] {
        assert!(
            validator.contains(wording),
            "cross-city validator must fail closed on drift: must contain {wording:?}"
        );
    }
    // No automatic repair path may exist in the validator: no ALTER/DROP
    // statement forms of any kind.
    for repair_form in ["ALTER TABLE", "DROP TABLE", "DROP COLUMN", "ADD COLUMN"] {
        assert!(
            !validator.contains(repair_form),
            "cross-city validator must not attempt automatic repair: {repair_form:?}"
        );
    }

    // The six-table creator contract must remain exactly as registered:
    // every table keeps its runtime column contract and index contract.
    assert_eq!(
        CROSS_CITY_SCHEMA_TABLES,
        &[
            "authorization_cross_city_operation",
            "authorization_cross_city_vote",
            "authorization_cross_city_city_state",
            "authorization_cross_city_gate",
            "authorization_cross_city_outbox",
            "authorization_cross_city_inbox",
        ][..]
    );
    assert_eq!(CROSS_CITY_SCHEMA_TABLES.len(), 6);
    for table in CROSS_CITY_SCHEMA_TABLES {
        assert!(CROSS_CITY_SCHEMA_COLUMN_CONTRACTS
            .iter()
            .any(|column| column.table == *table));
        assert!(CROSS_CITY_SCHEMA_INDEXES
            .iter()
            .any(|(index_table, _, _, _)| *index_table == *table));
    }
}

#[test]
fn required_schema_contract_no_longer_requires_legacy_snapshot_tables() {
    // After 20260827000002 has dropped the legacy snapshot tables
    // (rule_set_snapshot / permission_rule_snapshot /
    // rule_set_snapshot_manifest) the startup/migration contract must not
    // demand them, otherwise every later connect_and_validate_schema would
    // fail closed on the dropped (decommissioned) schema.
    assert!(!REQUIRED_SCHEMA_COLUMNS.iter().any(|(table, _)| matches!(
        *table,
        "rule_set_snapshot" | "permission_rule_snapshot" | "rule_set_snapshot_manifest"
    )));
    assert!(!REQUIRED_SCHEMA_INDEXES
        .iter()
        .any(|(table, _, _, _)| matches!(
            *table,
            "rule_set_snapshot" | "permission_rule_snapshot" | "rule_set_snapshot_manifest"
        )));

    // Pre-drop enforcement is retained conditionally: the strict column
    // contracts still exist and the schema validator applies them exactly
    // when the table is still present.
    assert_eq!(
        RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT.table,
        "rule_set_snapshot"
    );
    for table in ["permission_rule_snapshot", "rule_set_snapshot"] {
        assert!(SNAPSHOT_VALIDITY_COLUMN_CONTRACTS
            .iter()
            .any(|expected| expected.table == table));
    }
    let source = include_str!("../migration.rs").replace("\r\n", "\n");
    let production_source = source
        .split("#[cfg(test)]")
        .next()
        .expect("production source must precede tests");
    let validator = production_source
        .split("pub async fn validate_schema_contract")
        .nth(1)
        .and_then(|body| {
            body.split("async fn validate_decommissionable_snapshot_column_contracts")
                .next()
        })
        .expect("schema contract validator must exist");
    assert!(
        validator.contains("validate_decommissionable_snapshot_column_contracts(pool).await?"),
        "validator must route the legacy snapshot contracts through the table-presence guard"
    );
    assert!(
        !validator.contains(
            "validate_schema_column_exact(pool, &RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT)"
        ),
        "validator must not validate the legacy generation fence unconditionally"
    );
    assert!(
        validator.contains("schema_table_exists(pool, \"rule_set_snapshot_manifest\")"),
        "validator must guard the manifest contracts behind a table-presence check"
    );
    assert!(
        validator
            .contains("validate_schema_columns(pool, RULE_SET_SNAPSHOT_MANIFEST_COLUMN_CONTRACTS)")
            && validator.contains("validate_indexes(pool, RULE_SET_SNAPSHOT_MANIFEST_INDEXES)"),
        "validator must keep validating the manifest contract while the table is present"
    );
    assert!(
            !validator.contains(
                "validate_decommissionable_snapshot_column_contracts(pool).await?;\n    validate_schema_columns(pool, RULE_SET_SNAPSHOT_MANIFEST_COLUMN_CONTRACTS)"
            ),
            "manifest contract validation must no longer run unconditionally"
        );
    let helper = production_source
        .split("async fn validate_decommissionable_snapshot_column_contracts")
        .nth(1)
        .and_then(|body| body.split("async fn schema_index_exists").next())
        .expect("decommissionable snapshot contract helper must exist");
    assert!(helper.contains(
        "schema_table_exists(pool, RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT.table)"
    ));
    assert!(helper.contains("schema_table_exists(pool, expected.table)"));
    assert!(helper.contains(
        "validate_schema_column_exact(pool, &RULE_SET_SNAPSHOT_PROJECTION_GENERATION_CONTRACT)"
    ));
}

#[test]
fn baseline_ready_requires_no_foreign_keys_on_all_baseline_tables() {
    let source = include_str!("../migration.rs").replace("\r\n", "\n");
    let baseline_ready_condition = source
        .split("let no_foreign_keys = schema_foreign_keys_match(pool, \"sod_violation\", &[])")
        .nth(1)
        .and_then(|body| {
            body.split("TrustgraphRuntimeSchemaState::BaselineReady")
                .next()
        })
        .expect("BaselineReady state condition must exist");
    assert!(baseline_ready_condition.contains("baseline_ready_indexes"));
    assert!(baseline_ready_condition.contains("other_tables_have_no_foreign_keys"));
    assert!(source.contains("schema_foreign_keys_match(pool, \"sod_policy\", &[])"));
    assert!(source.contains("schema_foreign_keys_match(pool, \"identity_global_admin\", &[])"));
}
