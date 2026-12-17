#![allow(dead_code)]
#![cfg_attr(
    not(feature = "test-support"),
    doc = r#"
The isolated credential-revocation fixture helper is unavailable in a normal build.

```compile_fail
use astral_identity::unified_login_http::UnifiedLoginHttp;
let _ = UnifiedLoginHttp::credential_revocation_router_for_test;
```
"#
)]

#[cfg(test)]
#[path = "../../astral-db/tests/support/fresh_schema.rs"]
mod fresh_schema;

pub mod runtime;

pub use runtime::{api, auth, middleware, srv, unified_identity_authority, unified_login_http};
pub use runtime::{
    run, run_unified_with_credential_revocation_and_shutdown_and_drain, run_with_listen_addr,
    run_with_listen_addr_and_shutdown, run_with_listen_addr_and_shutdown_and_drain, AppState,
};
