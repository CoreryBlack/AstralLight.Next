//! Request-bound protected read, write and recovery adapters.
use astral_sdk::AccessToken;
use astral_sdk_contracts::{
    ApplicationManifest, ContractError, ExternalSubject, ManifestRoute, ResourceOperation,
    ResourceResolver,
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
mod business;
pub use business::{UnifiedBusinessClient, UnifiedBusinessError};
mod unified_owner;
mod unified_read;
mod unified_request;
mod unified_write;
pub use unified_owner::{
    ResolvedUnifiedTarget, UnifiedTargetLookupError, UnifiedTargetOwner, UnifiedTargetOwnerConfig,
    UnifiedTargetOwnerError, UnifiedTargetResolver, UNIFIED_TARGET_OBSERVATION_PATH,
};
pub use unified_read::PreparedUnifiedRead;
pub use unified_request::{
    UnifiedRequestBuildError, UnifiedRequestBuildInput, UnifiedSigningError, UnifiedSigningInput,
};

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDeclaration {
    pub method: String,
    pub path: String,
    pub resource_type: String,
    pub action: String,
    pub operation: ResourceOperation,
    pub resolver: ResourceResolver,
}

#[derive(Clone, Debug, Default)]
pub struct ManifestBuilder {
    app_id: String,
    revision: String,
    routes: Vec<RouteDeclaration>,
}

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("invalid route declaration: {0}")]
    Contract(#[from] ContractError),
    #[error("special actions must be explicit")]
    MissingSpecialAction,
    #[error("duplicate route declaration")]
    DuplicateRoute,
    #[error("route declarations exceed the configured maximum")]
    TooManyRoutes,
    #[error("a registered route has no explicit authorization declaration")]
    UndeclaredRoute,
}
impl ManifestBuilder {
    pub fn new(app_id: impl Into<String>, revision: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            revision: revision.into(),
            routes: Vec::new(),
        }
    }

    /// Ordinary actions may use only the explicit conventional mapping for
    /// GET/POST/PUT/PATCH/DELETE; other methods require a caller-supplied action.
    pub fn ordinary(
        &mut self,
        method: impl Into<String>,
        path: impl Into<String>,
        resource_type: impl Into<String>,
        action: Option<&str>,
        operation: ResourceOperation,
        resolver: ResourceResolver,
    ) -> Result<(), AdapterError> {
        let method = method.into();
        let action = action
            .map(str::to_owned)
            .or_else(|| match method.as_str() {
                "GET" => Some("read".into()),
                "POST" => Some("create".into()),
                "PUT" | "PATCH" => Some("update".into()),
                "DELETE" => Some("delete".into()),
                _ => None,
            })
            .ok_or(AdapterError::MissingSpecialAction)?;
        self.insert(RouteDeclaration {
            method,
            path: path.into(),
            resource_type: resource_type.into(),
            action,
            operation,
            resolver,
        })
    }

    /// Special actions such as publish/export/approve must be supplied explicitly.
    pub fn special(
        &mut self,
        method: impl Into<String>,
        path: impl Into<String>,
        resource_type: impl Into<String>,
        action: &str,
        operation: ResourceOperation,
        resolver: ResourceResolver,
    ) -> Result<(), AdapterError> {
        if action.is_empty() {
            return Err(AdapterError::MissingSpecialAction);
        }
        self.insert(RouteDeclaration {
            method: method.into(),
            path: path.into(),
            resource_type: resource_type.into(),
            action: action.into(),
            operation,
            resolver,
        })
    }

    fn insert(&mut self, route: RouteDeclaration) -> Result<(), AdapterError> {
        if self.routes.len() >= astral_sdk_contracts::MAX_MANIFEST_ROUTES {
            return Err(AdapterError::TooManyRoutes);
        }
        if self
            .routes
            .iter()
            .any(|existing| existing.method == route.method && existing.path == route.path)
        {
            return Err(AdapterError::DuplicateRoute);
        }
        self.routes.push(route);
        Ok(())
    }

    pub fn build(self) -> Result<ApplicationManifest, AdapterError> {
        if self.routes.is_empty() {
            return Err(AdapterError::UndeclaredRoute);
        }
        let manifest = ApplicationManifest {
            app_id: self.app_id,
            revision: self.revision,
            routes: self
                .routes
                .into_iter()
                .map(|route| ManifestRoute {
                    method: route.method,
                    path: route.path,
                    resource_type: route.resource_type,
                    action: route.action,
                    operation: route.operation,
                    resolver: route.resolver,
                })
                .collect(),
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Trusted local app registration. Its app/key/manifest are selected at
/// assembly/startup, never from request body or arbitrary IdP tokens.
pub struct ApplicationBinding {
    key_id: String,
    manifest: Arc<ApplicationManifest>,
    manifest_digest: String,
    signing_key: ed25519_dalek::SigningKey,
}

impl ApplicationBinding {
    /// Pin one immutable registration. The application ID comes from the manifest.
    pub fn new(
        manifest: Arc<ApplicationManifest>,
        key_id: String,
        signing_key: ed25519_dalek::SigningKey,
    ) -> Result<Self, ContractError> {
        astral_sdk_contracts::identifier(&key_id)?;
        if key_id.len() > 64 {
            return Err(ContractError::InvalidField {
                field: "key_id",
                reason: "exceeds key storage width",
            });
        }
        let manifest_digest = manifest.digest()?;
        Ok(Self {
            manifest,
            key_id,
            signing_key,
            manifest_digest,
        })
    }

    pub fn manifest(&self) -> &ApplicationManifest {
        &self.manifest
    }
}

/// Resolved only by the host application's trusted local authenticated session.
pub struct AuthenticatedActor {
    pub subject: ExternalSubject,
    pub session_token_id: String,
    pub gateway_access_token: AccessToken,
}

impl std::fmt::Debug for AuthenticatedActor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedActor")
            .field("subject", &self.subject)
            .field("session_token_id", &self.session_token_id)
            .field("gateway_access_token", &"[REDACTED]")
            .finish()
    }
}
fn random_nonce() -> Result<String, ()> {
    use base64::Engine as _;
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn unix_millis() -> Result<u64, ()> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ())?
            .as_millis(),
    )
    .map_err(|_| ())
}
