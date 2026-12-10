use super::*;

#[test]
fn combined_limits_are_bounded_and_nonzero() {
    let valid = UnifiedSnapshotLimits {
        max_bindings: 1,
        max_scopes: 1,
        max_revisions: 1,
        max_events: 1,
        max_batches: 1,
        max_batch_items: 1,
        timeout: Duration::from_secs(1),
    };
    assert!(valid.validate().is_ok());
    assert_eq!(
        UnifiedSnapshotLimits {
            max_scopes: 0,
            ..valid
        }
        .validate(),
        Err(UnifiedSnapshotError::InvalidRequest)
    );
    assert_eq!(
        UnifiedSnapshotLimits {
            max_scopes: MAX_SCOPES + 1,
            ..valid
        }
        .validate(),
        Err(UnifiedSnapshotError::InvalidRequest)
    );
    assert_eq!(
        UnifiedSnapshotLimits {
            max_bindings: 0,
            ..valid
        }
        .validate(),
        Err(UnifiedSnapshotError::InvalidRequest)
    );
    assert_eq!(
        UnifiedSnapshotLimits {
            max_revisions: 0,
            ..valid
        }
        .validate(),
        Err(UnifiedSnapshotError::InvalidRequest)
    );
    assert_eq!(
        UnifiedSnapshotLimits {
            timeout: Duration::ZERO,
            ..valid
        }
        .validate(),
        Err(UnifiedSnapshotError::InvalidRequest)
    );
}
