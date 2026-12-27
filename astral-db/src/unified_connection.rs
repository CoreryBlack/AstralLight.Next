//! Only a completed transaction may return a connection and its prepared
//! statements to the pool. Cancellation or an ambiguous result discards it.
use sqlx::{pool::PoolConnection, Connection, MySql, MySqlPool, Transaction};

pub struct UnifiedConnection {
    inner: PoolConnection<MySql>,
    complete: bool,
}

impl UnifiedConnection {
    pub async fn acquire(pool: &MySqlPool) -> Result<Self, sqlx::Error> {
        Ok(Self {
            inner: pool.acquire().await?,
            complete: false,
        })
    }

    pub async fn begin(&mut self) -> Result<Transaction<'_, MySql>, sqlx::Error> {
        // SET TRANSACTION applies only to the following transaction. SQLx
        // checks the server's in-transaction flag after the final response.
        self.inner
            .begin_with("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; START TRANSACTION")
            .await
    }

    pub(crate) async fn read_committed(&mut self) -> Result<Transaction<'_, MySql>, sqlx::Error> {
        self.inner
            .begin_with("SET TRANSACTION ISOLATION LEVEL READ COMMITTED; START TRANSACTION")
            .await
    }

    pub async fn consistent_transaction(&mut self) -> Result<Transaction<'_, MySql>, sqlx::Error> {
        self.inner.begin_with("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; START TRANSACTION WITH CONSISTENT SNAPSHOT").await
    }

    pub async fn snapshot(&mut self) -> Result<Transaction<'_, MySql>, sqlx::Error> {
        self.inner.begin_with("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY").await
    }

    /// Call only after SQLx has confirmed COMMIT or ROLLBACK.
    pub fn release(mut self) {
        self.complete = true;
    }
}

impl Drop for UnifiedConnection {
    fn drop(&mut self) {
        if !self.complete {
            self.inner.close_on_drop();
        }
    }
}
