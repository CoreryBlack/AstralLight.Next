// AstralLight 身份认证服务
//
// 对应 Java `AstralIdentity` 模块。
// 职责：用户注册、密码验证、JWT 签发。

#[path = "api.rs"]
pub mod api;
#[path = "auth.rs"]
pub mod auth;
#[path = "srv/mod.rs"]
pub mod srv;
#[path = "unified_identity_authority.rs"]
pub mod unified_identity_authority;
#[path = "unified_login_http.rs"]
pub mod unified_login_http;
#[path = "unified_runtime.rs"]
mod unified_runtime;
pub use unified_runtime::run_hosted;

use astral_common::config::AppConfig;
use axum::extract::FromRef;
use sqlx::MySqlPool;
use srv::{
    auth_service::AuthService, me_service::MeService, org_service::OrgService,
    user_service::UserService,
};
use std::sync::Arc;
/// 应用共享状态
#[derive(Clone)]
pub struct AppState {
    // DarkStar retirement boundary. Unified routers own separate state.
    #[cfg(not(test))]
    _retired_surface: Arc<astral_db::AuthorizationReadSurface>,
    pub config: Arc<AppConfig>,
    pub db: MySqlPool,
    pub me_service: Arc<MeService>,
    pub auth_service: Arc<AuthService>,
    pub user_service: Arc<UserService>,
    pub card_repository: Arc<dyn srv::card_repository::CardRepository>,
    pub org_service: Arc<OrgService>,
    /// Password-reset delivery is an explicit Identity-owned port. The default
    /// runtime implementation is unavailable until a safe provider or encrypted
    /// outbox worker is approved and wired here.
    pub password_reset_notifier: Arc<dyn srv::password::PasswordResetNotifier>,
}

impl FromRef<AppState> for MySqlPool {
    fn from_ref(state: &AppState) -> Self {
        state.db.clone()
    }
}

impl FromRef<AppState> for astral_common::config::AppConfig {
    fn from_ref(state: &AppState) -> Self {
        (*state.config).clone()
    }
}

#[path = "memory_v1.rs"]
pub mod memory_v1;
