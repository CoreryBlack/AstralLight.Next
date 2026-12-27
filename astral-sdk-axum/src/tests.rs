use super::*;
#[test]
fn manifest_builder_fails_closed_and_requires_explicit_special_actions() {
    let mut missing_special = ManifestBuilder::new("fixture_app", "manifest-1");
    assert!(missing_special
        .ordinary(
            "TRACE",
            "/records/{id}",
            "test_record",
            None,
            ResourceOperation::Object,
            ResourceResolver::Object {
                target_id_path: "/id".into(),
            },
        )
        .is_err());

    let mut duplicates = ManifestBuilder::new("fixture_app", "manifest-1");
    duplicates
        .ordinary(
            "GET",
            "/records/{id}",
            "test_record",
            None,
            ResourceOperation::ScopedCollection,
            ResourceResolver::ScopedCollection {
                target_id_path: "/{id}".into(),
            },
        )
        .unwrap();
    assert!(duplicates
        .special(
            "GET",
            "/records/{id}",
            "test_record",
            "export",
            ResourceOperation::ScopedCollection,
            ResourceResolver::ScopedCollection {
                target_id_path: "/{id}".into()
            },
        )
        .is_err());
    assert!(ManifestBuilder::new("fixture_app", "manifest-1")
        .build()
        .is_err());
}
