use super::MemoryV1State;
use astral_authorization_root::{
    memory_v1_registry::{RegistrySnapshot, RegistryStatus},
    memory_v1_request::RequestRootExtension,
    memory_v1_root::RootStatus,
};
use astral_common::{contract::ApiResponse, error::AppError};
use astral_types::AstralError;
use axum::{extract::State, routing::get, Extension, Json, Router};
use serde::Serialize;

pub fn routes() -> Router<MemoryV1State> {
    Router::new().route("/permission-rules/registry", get(list_resource_types))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistryResourceDto {
    // Match the alphabetical key order of the legacy serde_json map.
    actions: Vec<String>,
    description: (), // Serializes as explicit JSON null.
    resource_type: String,
    // memory—v1 §4.4 has no condition-expression language. Keep the legacy empty array.
    supported_conditions: [&'static str; 0],
}

// memory—v1 §4.9: Render only the active portion of one root-owned snapshot.
// Retired entries remain historical root facts, never usable directory entries.
fn resource_types_from_snapshot(snapshot: RegistrySnapshot) -> Vec<RegistryResourceDto> {
    snapshot
        .entries
        .into_iter()
        .filter(|entry| entry.status == RegistryStatus::Active)
        .map(|entry| RegistryResourceDto {
            actions: entry.actions,
            description: (),
            resource_type: entry.resource,
            supported_conditions: [],
        })
        .collect()
}

// memory—v1: Serve the registry only from the request-pinned root reader;
// missing/non-serving root or unavailable registry is PENDING, never global fallback.
async fn list_resource_types(
    State(_state): State<MemoryV1State>,
    root: Option<Extension<RequestRootExtension>>,
) -> Result<Json<ApiResponse<Vec<RegistryResourceDto>>>, AppError> {
    let root = root
        .map(|Extension(root)| root)
        .ok_or_else(|| AppError(AstralError::Pending("request root unavailable".into())))?;
    let snapshot = root
        .with_reader(|reader| {
            if reader.metadata().status != RootStatus::Serving {
                return Err(format!(
                    "memory-v1 root is not serving: {:?}",
                    reader.metadata().status
                ));
            }
            reader
                .registry_snapshot()
                .map_err(|error| format!("memory-v1 registry unavailable: {error}"))
        })
        .map_err(|error| AppError(AstralError::Pending(error.to_string())))?
        .map_err(|error| AppError(AstralError::Pending(error)))?;

    Ok(Json(ApiResponse::success(resource_types_from_snapshot(
        snapshot,
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_authorization_root::memory_v1_registry::RegistryEntryView;
    use axum::response::IntoResponse;
    #[tokio::test]
    // memory—v1: Compare wire bytes with the legacy JSON, including entry, action and key order.
    async fn registry_dto_renders_only_active_root_entries_with_legacy_shape() {
        let entries = resource_types_from_snapshot(RegistrySnapshot {
            version: 7,
            entries: vec![
                RegistryEntryView {
                    resource: "retiring_resource".into(),
                    actions: vec!["read".into()],
                    status: RegistryStatus::RetireRequested,
                },
                RegistryEntryView {
                    resource: "z_active_resource".into(),
                    actions: vec!["scan".into(), "read".into()],
                    status: RegistryStatus::Active,
                },
                RegistryEntryView {
                    resource: "retired_resource".into(),
                    actions: vec!["read".into()],
                    status: RegistryStatus::Retired,
                },
                RegistryEntryView {
                    resource: "a_active_resource".into(),
                    actions: vec!["read".into()],
                    status: RegistryStatus::Active,
                },
            ],
        });

        let response = ApiResponse::success(entries);
        let mut legacy = ApiResponse::success(serde_json::json!([
            {
                "resourceType": "z_active_resource",
                "actions": ["scan", "read"],
                "supportedConditions": [],
                "description": null,
            },
            {
                "resourceType": "a_active_resource",
                "actions": ["read"],
                "supportedConditions": [],
                "description": null,
            },
        ]));
        legacy.timestamp = response.timestamp;
        let expected = serde_json::to_vec(&legacy).expect("legacy response serializes");
        let body = axum::body::to_bytes(Json(response).into_response().into_body(), 4096)
            .await
            .expect("registry response body");
        assert_eq!(body.as_ref(), expected.as_slice());
    }

    #[tokio::test]
    // memory—v1: An empty root snapshot still serializes data as an empty array.
    async fn registry_dto_does_not_fabricate_entries_from_an_empty_root_snapshot() {
        let entries = resource_types_from_snapshot(RegistrySnapshot {
            version: 1,
            entries: Vec::new(),
        });
        let response = Json(ApiResponse::success(entries)).into_response();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("registry response body");
        let payload: serde_json::Value = serde_json::from_slice(&body).expect("valid JSON");
        assert_eq!(payload["data"], serde_json::json!([]));
    }
}
