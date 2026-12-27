//! Composite node. Rabbit deployments use the distributed commit and membership
//! protocol. Local deployments retain the supervised DarkStar journal.
use astral_common::config::{AppConfig, JwtValidationRole, MessageTransport};

mod memory_v1_composition;
mod memory_v1_service;
mod shutdown;

use astral_common::tracing::init_tracing;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => {
            let config = AppConfig::from_files_for("application", JwtValidationRole::Identity)?;
            if config.message_transport()? != MessageTransport::Rabbit {
                return memory_v1_service::run().await;
            }
            let addr = std::env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:9001".to_owned());
            shutdown::supervised(|stop| {
                astral_single_node::distributed::serve(config, &addr, None, stop)
            })
            .await
        }
        (Some(command), None) if command == "check-trusted-time" => {
            astral_single_node::trusted_time::check()
        }
        (Some(command), None) if command == "wait-trusted-time" => {
            astral_single_node::trusted_time::wait().await
        }
        (Some(command), None) if command == "inspect-startup-subject" => {
            memory_v1_service::inspect_startup_subject().await
        }
        _ => anyhow::bail!("usage: astral-single-node [inspect-startup-subject | check-trusted-time | wait-trusted-time]"),
    }
}
