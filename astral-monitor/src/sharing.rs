//! Platform deployment policy. Loaded once before the collector starts.
//! A metric name selects exactly one service per tenant. No wildcard,
//! implicit service, or last-writer-wins behaviour.
use astral_types::unified_authorization::AuthorizationId;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    tenant_id: AuthorizationId,
    service: String,
    metric: String,
}

#[derive(Default, Debug)]
pub(crate) struct MetricShares(BTreeMap<AuthorizationId, TenantShares>);

#[derive(Debug, Clone)]
pub(crate) struct TenantShares {
    pub(crate) tenant_id: AuthorizationId,
    services: BTreeMap<String, String>,
}

impl TenantShares {
    pub(crate) fn service(&self, metric: &str) -> Option<&str> {
        self.services.get(metric).map(String::as_str)
    }
}

impl MetricShares {
    pub(crate) fn load() -> anyhow::Result<Self> {
        match std::env::var("ASTRAL_MONITOR_METRIC_SHARES") {
            Ok(value) => Self::parse(&value),
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => anyhow::bail!("invalid Monitor metric sharing configuration"),
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &TenantShares> {
        self.0.values()
    }

    fn parse(value: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            value.len() <= 1024 * 1024,
            "metric sharing manifest too large"
        );
        let entries: Vec<Entry> = serde_json::from_str(value)
            .map_err(|_| anyhow::anyhow!("invalid Monitor metric sharing manifest"))?;
        anyhow::ensure!(entries.len() <= 4096, "too many metric shares");
        let mut policy = Self::default();
        let valid = |s: &str, max| {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        };
        for entry in entries {
            anyhow::ensure!(
                entry.tenant_id.as_bytes() != &[0; 16]
                    && valid(&entry.service, 128)
                    && valid(&entry.metric, 64),
                "invalid metric sharing entry"
            );
            let tenant = policy
                .0
                .entry(entry.tenant_id)
                .or_insert_with(|| TenantShares {
                    tenant_id: entry.tenant_id,
                    services: BTreeMap::new(),
                });
            anyhow::ensure!(
                tenant
                    .services
                    .insert(entry.metric, entry.service)
                    .is_none(),
                "duplicate tenant metric share"
            );
        }
        Ok(policy)
    }
}

#[cfg(test)]
fn tenant_id(n: u8) -> AuthorizationId {
    AuthorizationId::from_bytes([n; 16])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_deny_exact_tenant_service_and_metric() {
        assert_eq!(MetricShares::default().iter().count(), 0);
        let policy = MetricShares::parse(r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"identity","metric":"latency"},{"tenantId":"08080808-0808-0808-0808-080808080808","service":"gateway","metric":"latency"}]"#).unwrap();
        assert_eq!(policy.0[&tenant_id(7)].service("latency"), Some("identity"));
        assert_eq!(policy.0[&tenant_id(8)].service("latency"), Some("gateway"));
        assert_eq!(policy.0[&tenant_id(7)].service("Latency"), None);
        assert_eq!(policy.0[&tenant_id(7)].service("cpu_usage"), None);
        assert!(!policy.0.contains_key(&tenant_id(9)));
        for bad in [
            r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"a","metric":"x"},{"tenantId":"07070707-0707-0707-0707-070707070707","service":"b","metric":"x"}]"#,
            r#"[{"tenantId":"00000000-0000-0000-0000-000000000000","service":"a","metric":"x"}]"#,
            r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"*","metric":"x"}]"#,
            r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"a","metric":"x","enabled":false}]"#,
        ] {
            assert!(MetricShares::parse(bad).is_err());
        }
    }
}

#[cfg(test)]
mod isolation {
    use super::{tenant_id, MetricShares};
    use crate::repository::{MonitorRepository, SqlxMonitorRepository};
    use astral_types::AstralError;
    use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};

    #[tokio::test]
    async fn wrong_scope_and_unshared_metric_stop_before_sql() {
        let pool = MySqlPoolOptions::new().connect_lazy_with(MySqlConnectOptions::new());
        pool.close().await;
        assert!(SqlxMonitorRepository::for_tenant(pool.clone(), tenant_id(0)).is_err());
        assert!(
            MetricShares::parse(r#"[{"tenantId":7,"service":"gateway","metric":"latency"}]"#)
                .is_err()
        );
        let platform = SqlxMonitorRepository::new(pool.clone());
        let tenant = SqlxMonitorRepository::for_tenant(pool.clone(), tenant_id(7)).unwrap();
        assert!(matches!(
            platform.alert_counts().await,
            Err(AstralError::Validation(_))
        ));
        assert!(matches!(
            platform.list_notification_channels().await,
            Err(AstralError::Validation(_))
        ));
        assert!(matches!(
            tenant.metric_history(Default::default()).await,
            Err(AstralError::Validation(_))
        ));
        assert!(matches!(
            tenant.insert_metric("gateway", "latency", 4.).await,
            Err(AstralError::Validation(_))
        ));
        let policy =
            MetricShares::parse(r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"identity","metric":"latency"}]"#)
                .unwrap();
        let collector =
            SqlxMonitorRepository::collector(pool, policy.0[&tenant_id(7)].clone().into());
        let now = time::OffsetDateTime::now_utc();
        assert_eq!(
            collector
                .find_latest_metric_by_type("cpu_usage", now)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            tenant
                .find_latest_metric_by_type("latency", now)
                .await
                .unwrap(),
            None
        );
        assert!(collector
            .find_latest_metric_by_type("latency", now)
            .await
            .is_err());
        assert!(matches!(
            collector
                .insert_alert_history(1, "test", "cpu_usage", 9., "WARNING")
                .await,
            Err(AstralError::Validation(_))
        ));
    }

    #[tokio::test]
    #[ignore = "requires isolated MySQL 8 with CREATE TEMPORARY TABLES privilege"]
    async fn two_tenants_and_two_services_never_share_business_rows_implicitly() {
        let options: MySqlConnectOptions = std::env::var("ASTRAL_MONITOR_TEST_DATABASE_URL")
            .expect("isolated Monitor test DB required")
            .parse()
            .unwrap();
        let pool = MySqlPoolOptions::new()
            .max_connections(1)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    let ddl = include_str!("../../astral-db/fresh-schema/monitor.sql")
                        .replace("CREATE TABLE IF NOT EXISTS", "CREATE TEMPORARY TABLE");
                    for statement in ddl.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                        sqlx::query(statement)
                            .execute(&mut *conn)
                            .await
                            .expect("temporary monitor schema must be valid MySQL");
                    }
                    Ok(())
                })
            })
            .connect_with(options)
            .await
            .unwrap();
        let platform = SqlxMonitorRepository::new(pool.clone());
        let first = SqlxMonitorRepository::for_tenant(pool.clone(), tenant_id(7)).unwrap();
        let second = SqlxMonitorRepository::for_tenant(pool.clone(), tenant_id(8)).unwrap();
        let rule = first
            .create_alert_rule("test", "latency", ">", 1., 60, "WARNING")
            .await
            .unwrap();
        let channel = first
            .create_notification_channel("test", "EMAIL", None)
            .await
            .unwrap();
        first
            .record_activity("test", "test", "private", "info", "test")
            .await
            .unwrap();
        assert!(second.get_alert_rule(rule.id).await.unwrap().is_none());
        assert!(second.delete_alert_rule(rule.id).await.is_err());
        assert!(second.toggle_alert_rule(rule.id).await.is_err());
        assert!(second
            .get_notification_channel(channel.id)
            .await
            .unwrap()
            .is_none());
        assert!(second
            .update_notification_channel(channel.id, "other", "EMAIL", None)
            .await
            .is_err());
        assert!(second
            .list_notification_channels()
            .await
            .unwrap()
            .is_empty());
        assert!(second.dashboard_activities().await.unwrap().is_empty());
        assert_eq!(first.dashboard_activities().await.unwrap().len(), 1);
        let policy =
            MetricShares::parse(r#"[{"tenantId":"07070707-0707-0707-0707-070707070707","service":"identity","metric":"latency"}]"#)
                .unwrap();
        let collector =
            SqlxMonitorRepository::collector(pool.clone(), policy.0[&tenant_id(7)].clone().into());
        platform
            .insert_metric("identity", "latency", 3.)
            .await
            .unwrap();
        platform
            .insert_metric("gateway", "latency", 9.)
            .await
            .unwrap();
        let service = crate::service::MonitorService::new(std::sync::Arc::new(collector));
        let alerts = service.evaluate_alert_rules(60).await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].actual_value, 3.);
        assert_eq!(first.alert_counts().await.unwrap(), (1, 1));
        assert_eq!(second.alert_counts().await.unwrap(), (0, 0));
        let history = first.dashboard_alerts().await.unwrap();
        assert!(second.acknowledge_alert(history[0].id).await.is_err());
        first.acknowledge_alert(history[0].id).await.unwrap();
        pool.close().await;
    }
}
