//! HTTP operations borrow the authority's transaction. Collector work uses
//! the pool. A closed request never falls back to a new connection.
use astral_types::AstralError;
use sqlx::{pool::PoolConnection, MySql, MySqlConnection, MySqlPool, Transaction};
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};

#[derive(Clone)]
pub struct MonitorTransaction(Arc<Mutex<Option<Transaction<'static, MySql>>>>);
impl MonitorTransaction {
    pub fn new(tx: Transaction<'static, MySql>) -> Self {
        Self(Arc::new(Mutex::new(Some(tx))))
    }
    pub async fn take(self) -> Option<Transaction<'static, MySql>> {
        self.0.lock().await.take()
    }
}

pub(super) enum Database {
    Pool(MySqlPool),
    Transaction(MonitorTransaction),
}
pub(super) enum Connection<'a> {
    Pooled(PoolConnection<MySql>),
    Locked(MappedMutexGuard<'a, MySqlConnection>),
}
impl Database {
    pub(super) async fn connection(&self) -> Result<Connection<'_>, AstralError> {
        match self {
            Self::Pool(pool) => pool
                .acquire()
                .await
                .map(Connection::Pooled)
                .map_err(super::db_error),
            Self::Transaction(tx) => {
                MutexGuard::try_map(tx.0.lock().await, |slot| slot.as_deref_mut())
                    .map(Connection::Locked)
                    .map_err(|_| AstralError::Database("monitor transaction closed".into()))
            }
        }
    }
}
impl Deref for Connection<'_> {
    type Target = MySqlConnection;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Pooled(c) => c,
            Self::Locked(c) => c,
        }
    }
}
impl DerefMut for Connection<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Pooled(c) => c,
            Self::Locked(c) => c,
        }
    }
}
