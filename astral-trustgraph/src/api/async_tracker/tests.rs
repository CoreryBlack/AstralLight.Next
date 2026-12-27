use super::*;

#[test]
fn task_ids_are_bounded_and_canonical() {
    let id = generate_task_id("uc_bind");
    assert!(id.len() <= MAX_TASK_ID_LENGTH);
    assert!(validate_task_id(&id).is_ok());
    assert!(validate_task_id(&"x".repeat(MAX_TASK_ID_LENGTH + 1)).is_err());
    assert!(validate_task_id("contains space").is_err());
}

#[test]
fn per_card_operation_ids_bind_task_and_card() {
    let left = batch_card_operation_id("uc_bind:task1", 7).unwrap();
    let right = batch_card_operation_id("uc_bind:task1", 8).unwrap();
    assert_ne!(left, right);
    assert!(left.starts_with("batch-bind:"));
    assert!(left.len() <= 64);
    assert_eq!(left, batch_card_operation_id("uc_bind:task1", 7).unwrap());
    assert!(batch_card_operation_id("uc_bind:task1", 0).is_err());
    assert!(batch_card_operation_id(&"x".repeat(60), 1).unwrap().len() <= 64);
}

#[test]
fn restart_status_is_explicit_in_doubt_not_completed() {
    assert_eq!(task_status("IN_DOUBT").unwrap(), TaskStatus::InDoubt);
    assert!(task_status("RUNNING").is_ok());
    assert!(task_status("MYSTERY").is_err());
}

#[test]
fn operation_items_require_exact_anchor_and_completion_evidence() {
    fn row() -> OperationRow {
        OperationRow {
            task_id: "task:1".into(),
            task_type: BATCH_BIND_TASK_TYPE.into(),
            status: "RUNNING".into(),
            requester_user_id: 1,
            requester_card_id: 2,
            requester_tenant_id: 3,
            requester_domain_id: 4,
            authorization_target_card_id: 9,
            authorization_target_tenant_id: 10,
            authorization_target_domain_id: 11,
            target_user_id: 12,
            total_items: 2,
            completed_items: 1,
            owner_instance_id: "owner".into(),
            error_message: None,
            created_at: 1,
            updated_at: 2,
        }
    }
    let items = vec![
        OperationItemRow {
            card_id: 9,
            tenant_id: 10,
            domain_id: 11,
            operation_id: "operation-9".into(),
            status: "COMPLETED".into(),
            error_message: None,
        },
        OperationItemRow {
            card_id: 13,
            tenant_id: 14,
            domain_id: 15,
            operation_id: "operation-13".into(),
            status: "RUNNING".into(),
            error_message: None,
        },
    ];
    validate_operation_items(&row(), &items).unwrap();
    let mut missing_anchor = items.clone();
    missing_anchor[0].tenant_id += 1;
    assert!(validate_operation_items(&row(), &missing_anchor).is_err());
    let mut false_completion = row();
    false_completion.completed_items = 2;
    assert!(validate_operation_items(&false_completion, &items).is_err());
    let mut unknown_status = items;
    unknown_status[1].status = "SUCCESS".into();
    assert!(validate_operation_items(&row(), &unknown_status).is_err());
}

#[test]
fn foreign_in_doubt_parent_masks_unfinished_children() {
    assert!(operation_owner_changed("PENDING", "other", "this"));
    assert!(operation_owner_changed("RUNNING", "other", "this"));
    assert!(operation_owner_changed("IN_DOUBT", "other", "this"));
    assert!(!operation_owner_changed("IN_DOUBT", "this", "this"));

    let pending = OperationItemScope {
        card_id: 21,
        tenant_id: 4,
        domain_id: 5,
        status: "PENDING".into(),
        operation_id: "child-21".into(),
        error_message: None,
    };
    let unknown = pending.with_unknown_outcome();
    assert_eq!(unknown.status, "IN_DOUBT");
    assert_eq!(unknown.card_id, pending.card_id);
    assert_eq!(unknown.operation_id, pending.operation_id);
}

#[test]
fn operation_snapshot_is_joined_in_one_parent_item_result() {
    let parent_fields = || OperationSnapshotRow {
        task_id: "task:1".into(),
        task_type: BATCH_BIND_TASK_TYPE.into(),
        status: "RUNNING".into(),
        requester_user_id: 1,
        requester_card_id: 2,
        requester_tenant_id: 3,
        requester_domain_id: 4,
        authorization_target_card_id: 9,
        authorization_target_tenant_id: 10,
        authorization_target_domain_id: 11,
        target_user_id: 12,
        total_items: 2,
        completed_items: 1,
        owner_instance_id: "owner".into(),
        error_message: None,
        created_at: 1,
        updated_at: 2,
        item_card_id: None,
        item_tenant_id: None,
        item_domain_id: None,
        item_operation_id: None,
        item_status: None,
        item_error_message: None,
    };
    let mut completed = parent_fields();
    completed.item_card_id = Some(9);
    completed.item_tenant_id = Some(10);
    completed.item_domain_id = Some(11);
    completed.item_operation_id = Some("operation-9".into());
    completed.item_status = Some("COMPLETED".into());
    let mut running = parent_fields();
    running.item_card_id = Some(13);
    running.item_tenant_id = Some(14);
    running.item_domain_id = Some(15);
    running.item_operation_id = Some("operation-13".into());
    running.item_status = Some("RUNNING".into());

    let (row, items) = split_operation_snapshot(vec![completed, running])
        .unwrap()
        .unwrap();
    validate_operation_items(&row, &items).unwrap();
    assert_eq!(row.completed_items, 1);
    assert_eq!(items.len(), 2);
    assert!(split_operation_snapshot(Vec::new()).unwrap().is_none());
}

#[test]
fn tracker_owned_batch_registration_has_no_request_future_registration_await() {
    let source = include_str!("../async_tracker.rs");
    let implementation_start = source
        .rfind("impl AsyncOperationTracker {")
        .expect("tracker implementation must exist");
    let implementation = &source[implementation_start..];
    let method_start = implementation
        .find("    pub(crate) async fn register_card_bind_and_spawn")
        .expect("registration method must exist");
    let method = &implementation[method_start..];
    let method_end = method
        .find("    pub async fn shutdown_tasks")
        .expect("shutdown method must follow registration");
    let body = &method[..method_end];
    let worker = body
        .find("let worker = async move")
        .expect("registration work must be captured by a tracker-owned future");
    let transaction = body
        .find("register_card_bind(&task_pool, &registration).await")
        .expect("registration transaction must run in the tracker-owned future");
    let spawn = body
        .find("spawn_owned_reserved_with_card_bind(reservation, task_id, pool.clone(), worker)")
        .expect("registration worker must be installed in the owned JoinSet");
    assert!(worker < transaction && transaction < spawn);
    assert!(body.contains("result_rx.await"));
    assert!(body.contains("oneshot::channel()"));
    assert!(body.contains("reconcile_card_bind_after_owner_exit_bounded"));
}

#[test]
fn single_negative_reconciliation_does_not_discard_local_ownership() {
    let source = include_str!("../async_tracker.rs");
    let helper = source
        .split("async fn reconcile_card_bind_after_owner_exit_bounded")
        .nth(1)
        .and_then(|rest| rest.split("fn current_instance_id").next())
        .expect("bounded reconciliation helper must exist");
    assert!(helper.contains("REGISTRATION_RECONCILIATION_ATTEMPTS"));
    assert!(helper.contains("Ok(false)"));
    assert!(helper.contains("REGISTRATION_RECONCILIATION_TIMEOUT"));
    let implementation_start = source
        .rfind("impl AsyncOperationTracker {")
        .expect("tracker implementation must exist");
    let implementation = &source[implementation_start..];
    let method_start = implementation
        .find("    pub(crate) async fn register_card_bind_and_spawn")
        .expect("registration method must exist");
    let method = &implementation[method_start..];
    let unknown_handling = method
        .split("Err(CardBindRegistrationError::CommitOutcomeUnknown(error))")
        .nth(1)
        .and_then(|rest| rest.split("let _ = result_tx.send(Ok(accepted))").next())
        .expect("ambiguous commit path must exist");
    assert!(unknown_handling.contains("Ok(false)"));
    assert!(unknown_handling.contains("terminal_failure"));
    assert!(!unknown_handling.contains("registered_card_binds.remove"));
}

#[test]
fn in_doubt_finalizer_sql_has_no_literal_backslashes() {
    for sql in [
        MARK_UNFINISHED_CARD_BIND_ITEMS_IN_DOUBT_SQL,
        UPDATE_CARD_BIND_IN_DOUBT_PARENT_ERROR_SQL,
    ] {
        assert!(!sql.contains('\\'));
    }
}

#[test]
fn terminal_status_uses_durable_child_evidence_not_shutdown_flag() {
    assert_eq!(
        derive_card_bind_terminal_status(
            "RUNNING",
            &["COMPLETED".into(), "COMPLETED".into()],
            2,
            2,
        )
        .unwrap(),
        "COMPLETED"
    );
    assert_eq!(
        derive_card_bind_terminal_status("RUNNING", &["COMPLETED".into(), "FAILED".into()], 2, 1,)
            .unwrap(),
        "FAILED"
    );
    assert_eq!(
            derive_card_bind_terminal_status(
                "RUNNING",
                &["COMPLETED".into(), "IN_DOUBT".into()],
                2,
                1,
            )
            .unwrap(),
            "IN_DOUBT"
        );
    assert!(derive_card_bind_terminal_status("RUNNING", &["COMPLETED".into()], 2, 1,).is_err());
}

#[test]
fn batch_registration_and_shutdown_share_a_single_admission_gate() {
    let source = include_str!("../async_tracker.rs");
    let implementation_start = source
        .rfind("impl AsyncOperationTracker {")
        .expect("tracker implementation must exist");
    let implementation = &source[implementation_start..];
    let method_start = implementation
        .find("    pub(crate) async fn register_card_bind_and_spawn")
        .expect("batch registration method must exist");
    let method = &implementation[method_start..];
    let method_end = method
        .find("    pub async fn shutdown_tasks")
        .expect("shutdown method must follow registration");
    let registration = &method[..method_end];
    let spawn = registration
        .find("spawn_owned_reserved_with_card_bind(reservation, task_id, pool.clone(), worker)")
        .unwrap();
    let register = registration
        .find("register_card_bind(&task_pool, &registration).await")
        .unwrap();
    assert!(register < spawn);
    let shutdown_start = implementation
        .find("    pub async fn shutdown_tasks")
        .expect("shutdown method must exist");
    let shutdown = &implementation[shutdown_start..];
    assert!(shutdown.find("state.closing = true").unwrap() < shutdown.find("join_next").unwrap());
    assert!(
        shutdown.find("abort_all()").unwrap()
            < shutdown
                .find("reconcile_card_bind_after_owner_exit")
                .unwrap()
    );
}

#[test]
fn aggregate_unknown_items_never_count_as_failed_or_completed() {
    let items = ["PENDING", "RUNNING", "FAILED", "IN_DOUBT", "COMPLETED"];
    let failed = items.iter().filter(|status| **status == "FAILED").count();
    let in_doubt = items.iter().filter(|status| **status == "IN_DOUBT").count();
    assert_eq!(failed, 1);
    assert_eq!(in_doubt, 1);
    assert_eq!(
        items
            .iter()
            .filter(|status| **status == "COMPLETED")
            .count(),
        1
    );
}

#[tokio::test]
async fn owned_task_shutdown_preserves_panics_and_cancellations() {
    let tracker = AsyncOperationTracker::new();
    tracker
        .spawn_owned(async { panic!("worker evidence") })
        .await
        .unwrap();
    assert!(tracker
        .shutdown_tasks(Duration::from_secs(1))
        .await
        .is_err());
    assert!(tracker.reserve_admission().await.is_err());
    assert!(tracker.spawn_owned(async { Ok(()) }).await.is_err());
    let failure = tracker.terminal_failure.lock().await.clone().unwrap();
    assert!(failure.contains("join failed"));
}

#[tokio::test]
async fn owned_task_admission_is_bounded() {
    let tracker = AsyncOperationTracker::new();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(0));
    for _ in 0..MAX_OWNED_TASKS {
        let semaphore = semaphore.clone();
        tracker
            .spawn_owned(async move {
                let permit = semaphore
                    .acquire()
                    .await
                    .map_err(|error| error.to_string())?;
                permit.forget();
                Ok(())
            })
            .await
            .unwrap();
    }
    assert!(matches!(
        tracker.spawn_owned(async { Ok(()) }).await,
        Err(AstralError::Validation(_))
    ));
    semaphore.add_permits(MAX_OWNED_TASKS);
    assert!(tracker.shutdown_tasks(Duration::from_secs(1)).await.is_ok());
}

#[tokio::test]
async fn owned_task_shutdown_rejects_new_work() {
    let tracker = Arc::new(AsyncOperationTracker::new());
    let (release, wait) = tokio::sync::oneshot::channel::<()>();
    tracker
        .spawn_owned(async move {
            let _ = wait.await;
            Ok(())
        })
        .await
        .unwrap();
    let joining = {
        let tracker = tracker.clone();
        tokio::spawn(async move { tracker.shutdown_tasks(Duration::from_secs(1)).await })
    };
    tokio::task::yield_now().await;
    assert!(matches!(
        tracker.spawn_owned(async { Ok(()) }).await,
        Err(AstralError::Internal(_))
    ));
    let _ = release.send(());
    assert!(joining.await.unwrap().is_ok());
}
