use super::*;

fn image(key: &[u8], value: &[u8]) -> CandidateContentImage {
    let families = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| {
            let rows = if family == ContentFamily::Bindings {
                vec![CandidateContentRow {
                    key: key.into(),
                    value: value.into(),
                }]
            } else {
                vec![]
            };
            (family, rows)
        });
    CandidateContentImage::prepare(
        families,
        ContentMirrorLimits::new(20, 100, Duration::from_secs(30)).unwrap(),
    )
    .unwrap()
}

#[test]
fn exact_bytes_and_framing_change_the_candidate_comparison() {
    let first = image(b"a", b"bc");
    let same = image(b"a", b"bc");
    let changed = image(b"ab", b"c");
    assert!(first.exactly_matches(&same));
    assert!(!first.exactly_matches(&changed));
    assert_ne!(first.digest(), changed.digest());
    assert_eq!(
        first.get(ContentFamily::Bindings, b"a"),
        Some(b"bc".as_slice())
    );
    assert_eq!(first.get(ContentFamily::UserCards, b"a"), None);
}

#[test]
fn omitted_or_duplicate_families_and_rows_fail_closed() {
    let limits = ContentMirrorLimits::new(20, 100, Duration::from_secs(30)).unwrap();
    assert!(matches!(
        CandidateContentImage::prepare([], limits),
        Err(ContentMirrorError::Invalid)
    ));
    let duplicate_families = CandidateContentImage::families()
        .iter()
        .copied()
        .chain([ContentFamily::Users])
        .map(|family| (family, vec![]));
    assert!(matches!(
        CandidateContentImage::prepare(duplicate_families, limits),
        Err(ContentMirrorError::Invalid)
    ));
    let duplicate_rows = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| {
            let rows = if family == ContentFamily::Users {
                vec![
                    CandidateContentRow {
                        key: vec![1],
                        value: vec![2],
                    },
                    CandidateContentRow {
                        key: vec![1],
                        value: vec![3],
                    },
                ]
            } else {
                vec![]
            };
            (family, rows)
        });
    assert!(matches!(
        CandidateContentImage::prepare(duplicate_rows, limits),
        Err(ContentMirrorError::Invalid)
    ));
}

#[test]
fn bounds_and_compare_exchange_prevent_partial_or_stale_publication() {
    let limited = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| {
            (
                family,
                if family == ContentFamily::Users {
                    vec![CandidateContentRow {
                        key: vec![1],
                        value: vec![2, 3],
                    }]
                } else {
                    vec![]
                },
            )
        });
    assert!(matches!(
        CandidateContentImage::prepare(
            limited,
            ContentMirrorLimits::new(1, 2, Duration::from_secs(30)).unwrap()
        ),
        Err(ContentMirrorError::Capacity)
    ));
    let owner = ContentMirror::new();
    let other = ContentMirror::new();
    let empty = owner.observe();
    assert!(empty.image().is_none());
    let first = owner.publish(&empty, image(b"a", b"one")).unwrap();
    assert!(!owner.is_current(&empty));
    assert!(matches!(
        owner.publish(&empty, image(b"a", b"old")),
        Err(ContentMirrorError::Changed)
    ));
    assert!(matches!(
        other.publish(&first, image(b"a", b"bad")),
        Err(ContentMirrorError::Changed)
    ));
    let next = owner.publish(&first, image(b"a", b"one")).unwrap();
    assert_eq!(next.generation(), 2);
    assert!(!owner.is_current(&first));
    assert_eq!(
        first.image().unwrap().get(ContentFamily::Bindings, b"a"),
        Some(b"one".as_slice())
    );
}

#[test]
fn expired_observations_are_unavailable_and_cleanup_does_not_revive_them() {
    let owner = ContentMirror::new();
    owner.current.store(Arc::new(Version {
        generation: 1,
        image: Some(Arc::new(image(b"a", b"old"))),
        expires_at: Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()),
        revisions: Default::default(),
    }));
    let old = owner.observe();
    assert!(old.image().is_none());
    assert!(!owner.is_current(&old));
    assert!(matches!(
        owner.publish(&old, image(b"a", b"new")),
        Err(ContentMirrorError::Changed)
    ));
    assert_eq!(owner.clear_expired(), Ok(true));
    assert!(old.image().is_none());
    assert!(owner.observe().image().is_none());
    assert_eq!(owner.clear_expired(), Ok(false));
}

#[test]
fn competing_publications_have_exactly_one_winner() {
    let owner = ContentMirror::new();
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            let expected = owner.observe();
            gate.wait();
            owner.publish(&expected, image(b"key", b"left")).is_ok()
        });
        let right = scope.spawn(|| {
            let expected = owner.observe();
            gate.wait();
            owner.publish(&expected, image(b"key", b"right")).is_ok()
        });
        assert_ne!(left.join().unwrap(), right.join().unwrap());
    });
    assert_eq!(owner.observe().generation(), 1);
}

#[test]
fn publication_never_extends_an_expired_source_snapshot() {
    let owner = ContentMirror::new();
    let mut candidate = image(b"a", b"old");
    candidate.source_deadline = Instant::now().checked_sub(Duration::from_secs(1));
    assert!(matches!(
        owner.publish(&owner.observe(), candidate),
        Err(ContentMirrorError::Changed)
    ));
    assert!(owner.observe().image().is_none());
}

fn scoped_image(rows: &[(&[u8], &[u8])]) -> CandidateContentImage {
    let families = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| {
            let values = if family == ContentFamily::Bindings {
                rows.iter()
                    .map(|(key, value)| CandidateContentRow {
                        key: key.to_vec(),
                        value: value.to_vec(),
                    })
                    .collect()
            } else {
                vec![]
            };
            (family, values)
        });
    CandidateContentImage::prepare(
        families,
        ContentMirrorLimits::new(64, 4096, Duration::from_secs(30)).unwrap(),
    )
    .unwrap()
}

#[test]
fn scoped_versions_ignore_unrelated_rows_but_detect_deletion_and_aba() {
    let mirror = ContentMirror::new();
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"one"), (b"b", b"one")]),
        )
        .unwrap();
    let earlier = mirror.observe();
    let stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[(ContentFamily::Bindings, b"a".to_vec())],
            &[],
        )
        .unwrap();
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"one"), (b"b", b"two")]),
        )
        .unwrap();
    assert!(mirror.scoped_content_is_current(&stamp));
    let late_stamp = mirror
        .observe_scoped_content(earlier, &[(ContentFamily::Bindings, b"a".to_vec())], &[])
        .unwrap();
    assert!(mirror.scoped_content_is_current(&late_stamp));
    let mut expired_stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[(ContentFamily::Bindings, b"a".to_vec())],
            &[],
        )
        .unwrap();
    expired_stamp.limit_deadline(Instant::now());
    assert!(!mirror.scoped_content_is_current(&expired_stamp));
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"two"), (b"b", b"two")]),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"one"), (b"b", b"two")]),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
    let absent = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[(ContentFamily::Bindings, b"missing".to_vec())],
            &[],
        )
        .unwrap();
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"one"), (b"b", b"two"), (b"missing", b"x")]),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&absent));
    mirror
        .publish(
            &mirror.observe(),
            scoped_image(&[(b"a", b"one"), (b"b", b"two")]),
        )
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&absent));
}

fn group_image(first: &[[u8; 16]], second: &[[u8; 16]]) -> CandidateContentImage {
    let mut image = scoped_image(&[]);
    let mut bindings = im::OrdMap::new();
    if !first.is_empty() {
        bindings.insert([1; 16], first.to_vec());
    }
    if !second.is_empty() {
        bindings.insert([2; 16], second.to_vec());
    }
    image.policy_index = Some(policy_index::PolicyIndex {
        bytes: 0,
        bindings,
        binding_confirmations: im::OrdMap::new(),
        rule_confirmations: im::OrdMap::new(),
        registry: None,
        tenant_tree_generation: None,
    });
    image
}

#[test]
fn collection_membership_is_versioned_per_target_and_retains_tombstones() {
    let mirror = ContentMirror::new();
    mirror
        .publish(&mirror.observe(), group_image(&[[3; 16]], &[[4; 16]]))
        .unwrap();
    let stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[],
            &[(ContentCollection::CardBindings, [1; 16])],
        )
        .unwrap();
    mirror
        .publish(&mirror.observe(), group_image(&[[3; 16]], &[[5; 16]]))
        .unwrap();
    assert!(mirror.scoped_content_is_current(&stamp));
    mirror
        .publish(&mirror.observe(), group_image(&[], &[[5; 16]]))
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
    mirror
        .publish(&mirror.observe(), group_image(&[[3; 16]], &[[5; 16]]))
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
}

fn publication_image(first: u8, second: u8) -> CandidateContentImage {
    let mut first_key = vec![8; 16];
    first_key.push(1);
    first_key.extend_from_slice(&[1; 16]);
    let mut second_key = vec![8; 16];
    second_key.push(1);
    second_key.extend_from_slice(&[2; 16]);
    let families = CandidateContentImage::families()
        .iter()
        .copied()
        .map(|family| {
            let rows = if family == ContentFamily::PublicationHeads {
                vec![
                    CandidateContentRow {
                        key: first_key.clone(),
                        value: vec![first],
                    },
                    CandidateContentRow {
                        key: second_key.clone(),
                        value: vec![second],
                    },
                ]
            } else {
                vec![]
            };
            (family, rows)
        });
    let mut image = CandidateContentImage::prepare(
        families,
        ContentMirrorLimits::new(64, 4096, Duration::from_secs(30)).unwrap(),
    )
    .unwrap();
    image.policy_index = Some(policy_index::PolicyIndex {
        bytes: 0,
        bindings: im::OrdMap::new(),
        binding_confirmations: im::OrdMap::new(),
        rule_confirmations: im::OrdMap::new(),
        registry: None,
        tenant_tree_generation: None,
    });
    image
}

#[test]
fn scoped_publication_tracks_only_its_aggregate_and_detects_aba() {
    let mirror = ContentMirror::new();
    mirror
        .publish(&mirror.observe(), publication_image(1, 1))
        .unwrap();
    let stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[],
            &[(ContentCollection::CardPublication, [1; 16])],
        )
        .unwrap();
    mirror
        .publish(&mirror.observe(), publication_image(1, 2))
        .unwrap();
    assert!(mirror.scoped_content_is_current(&stamp));
    mirror
        .publish(&mirror.observe(), publication_image(2, 2))
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
    mirror
        .publish(&mirror.observe(), publication_image(1, 2))
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
}

#[test]
fn losing_and_restoring_the_policy_index_invalidates_old_scope_stamps() {
    let mirror = ContentMirror::new();
    mirror
        .publish(&mirror.observe(), group_image(&[[3; 16]], &[]))
        .unwrap();
    let stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[],
            &[(ContentCollection::CardBindings, [1; 16])],
        )
        .unwrap();
    mirror
        .publish(&mirror.observe(), scoped_image(&[]))
        .unwrap();
    mirror
        .publish(&mirror.observe(), group_image(&[[3; 16]], &[]))
        .unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
}

#[test]
fn binding_content_change_invalidates_collection_even_if_id_set_is_unchanged() {
    fn candidate(flag: u8) -> CandidateContentImage {
        let mut value = vec![1, ContentFamily::Bindings as u8];
        value.extend_from_slice(&[1; 16]);
        value.push(flag);
        let mut image = scoped_image(&[(&[3; 16], &value)]);
        let mut bindings = im::OrdMap::new();
        bindings.insert([1; 16], vec![[3; 16]]);
        image.policy_index = Some(policy_index::PolicyIndex {
            bytes: 0,
            bindings,
            binding_confirmations: im::OrdMap::new(),
            rule_confirmations: im::OrdMap::new(),
            registry: None,
            tenant_tree_generation: None,
        });
        image
    }
    let mirror = ContentMirror::new();
    mirror.publish(&mirror.observe(), candidate(1)).unwrap();
    let stamp = mirror
        .observe_scoped_content(
            mirror.observe(),
            &[],
            &[(ContentCollection::CardBindings, [1; 16])],
        )
        .unwrap();
    mirror.publish(&mirror.observe(), candidate(2)).unwrap();
    assert!(!mirror.scoped_content_is_current(&stamp));
}
