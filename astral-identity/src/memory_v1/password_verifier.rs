use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;

const PASSWORD_VERIFICATION_PERMITS: usize = 4;
const PASSWORD_VERIFICATION_WAITERS: usize = 32;
const PASSWORD_VERIFICATION_WAIT: Duration = Duration::from_secs(5);
// A fixed valid PHC with the same cost parameters as auth::hash_password. The
// verification result is always discarded; this value is never an identity.
pub(super) const DUMMY_PASSWORD_HASH: &str =
    "$argon2id$v=19$m=16384,t=1,p=4$c29tZXNhbHQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PasswordVerification {
    Matched,
    Mismatched,
    InvalidHash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PasswordVerificationError {
    Saturated,
    WorkerFailed,
}

#[async_trait]
pub(super) trait PasswordHashVerifier: Send + Sync {
    async fn verify(
        &self,
        password: String,
        password_hash: String,
    ) -> Result<PasswordVerification, PasswordVerificationError>;

    async fn verify_dummy(
        &self,
        password: String,
    ) -> Result<PasswordVerification, PasswordVerificationError> {
        self.verify(password, DUMMY_PASSWORD_HASH.to_owned()).await
    }
}

#[derive(Clone)]
struct BoundedPasswordHashVerifier {
    permits: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    wait_timeout: Duration,
}

impl BoundedPasswordHashVerifier {
    fn with_permits(permits: usize) -> Self {
        Self::with_capacity(
            permits,
            PASSWORD_VERIFICATION_WAITERS,
            PASSWORD_VERIFICATION_WAIT,
        )
    }

    fn with_capacity(permits: usize, waiters: usize, wait_timeout: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            waiters: Arc::new(Semaphore::new(waiters)),
            wait_timeout,
        }
    }

    async fn run_blocking<F>(
        &self,
        work: F,
    ) -> Result<PasswordVerification, PasswordVerificationError>
    where
        F: FnOnce() -> PasswordVerification + Send + 'static,
    {
        // Preserve the public async authenticator's non-Tokio callers: without
        // a runtime, run one permitted job synchronously as the old path did.
        // Such callers never enter the timed queue or bypass the shared limit.
        if tokio::runtime::Handle::try_current().is_err() {
            let permit = self
                .permits
                .clone()
                .try_acquire_owned()
                .map_err(|error| match error {
                    tokio::sync::TryAcquireError::Closed => PasswordVerificationError::WorkerFailed,
                    tokio::sync::TryAcquireError::NoPermits => PasswordVerificationError::Saturated,
                })?;
            return std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _permit = permit;
                work()
            }))
            .map_err(|_| PasswordVerificationError::WorkerFailed);
        }

        // Bound both executing jobs and queued requests. A cancelled waiter
        // releases its queue slot; an executing job retains its permit until
        // the blocking closure actually finishes, even if its caller leaves.
        let permit = match self.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(tokio::sync::TryAcquireError::Closed) => {
                return Err(PasswordVerificationError::WorkerFailed);
            }
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                let waiter = self
                    .waiters
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| PasswordVerificationError::Saturated)?;
                // Tokio permits a runtime without a time driver. Creating a
                // timeout there panics; fail closed rather than unwind through
                // the public authenticator or wait without a deadline.
                let wait_timeout = self.wait_timeout;
                let deadline = std::panic::catch_unwind(|| tokio::time::sleep(wait_timeout))
                    .map_err(|_| PasswordVerificationError::WorkerFailed)?;
                let permit = tokio::select! {
                    biased;
                    result = self.permits.clone().acquire_owned() => {
                        result.map_err(|_| PasswordVerificationError::WorkerFailed)?
                    }
                    () = deadline => return Err(PasswordVerificationError::Saturated),
                };
                drop(waiter);
                permit
            }
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| PasswordVerificationError::WorkerFailed)
    }
}

#[async_trait]
impl PasswordHashVerifier for BoundedPasswordHashVerifier {
    async fn verify(
        &self,
        password: String,
        password_hash: String,
    ) -> Result<PasswordVerification, PasswordVerificationError> {
        self.run_blocking(move || verify_argon2id(&password, &password_hash))
            .await
    }
}

fn verify_argon2id(password: &str, password_hash: &str) -> PasswordVerification {
    use argon2::password_hash::{Error, PasswordHash, PasswordVerifier};

    let Ok(parsed_hash) = PasswordHash::new(password_hash) else {
        return PasswordVerification::InvalidHash;
    };
    if parsed_hash.algorithm.as_str() != "argon2id"
        || parsed_hash.salt.is_none()
        || parsed_hash.hash.is_none()
    {
        return PasswordVerification::InvalidHash;
    }

    match argon2::Argon2::default().verify_password(password.as_bytes(), &parsed_hash) {
        Ok(()) => PasswordVerification::Matched,
        Err(Error::Password) => PasswordVerification::Mismatched,
        Err(_) => PasswordVerification::InvalidHash,
    }
}

pub(super) fn shared_password_verifier() -> Arc<dyn PasswordHashVerifier> {
    static VERIFIER: OnceLock<Arc<BoundedPasswordHashVerifier>> = OnceLock::new();
    VERIFIER
        .get_or_init(|| {
            Arc::new(BoundedPasswordHashVerifier::with_permits(
                PASSWORD_VERIFICATION_PERMITS,
            ))
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::super::{
        AuthenticationFailure, MemoryV1CredentialAuthenticationError,
        MemoryV1CredentialAuthenticator, MemoryV1CredentialRecord, MemoryV1CredentialRepository,
        MemoryV1CredentialRepositoryError, MemoryV1CredentialStatus,
    };
    use super::{
        shared_password_verifier, BoundedPasswordHashVerifier, PasswordHashVerifier,
        PasswordVerification, PasswordVerificationError, DUMMY_PASSWORD_HASH,
    };
    use crate::memory_v1_service::MemoryV1FileCredentials;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const USER: astral_types::unified_authorization::AuthorizationId =
        astral_types::unified_authorization::AuthorizationId::from_bytes([1; 16]);

    #[derive(Default)]
    struct FakeCredentialRepository {
        record: Option<MemoryV1CredentialRecord>,
        lookups: AtomicUsize,
    }

    #[async_trait]
    impl MemoryV1CredentialRepository for FakeCredentialRepository {
        async fn find_by_identifier(
            &self,
            _normalized_identifier: &str,
        ) -> Result<Option<MemoryV1CredentialRecord>, MemoryV1CredentialRepositoryError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(self.record.clone())
        }
    }

    #[derive(Default)]
    struct StubPasswordVerifier {
        seen_hashes: Mutex<Vec<String>>,
        outcomes: Mutex<HashMap<String, PasswordVerification>>,
        failure: Option<PasswordVerificationError>,
    }

    #[async_trait]
    impl PasswordHashVerifier for StubPasswordVerifier {
        async fn verify(
            &self,
            _password: String,
            password_hash: String,
        ) -> Result<PasswordVerification, PasswordVerificationError> {
            self.seen_hashes.lock().unwrap().push(password_hash.clone());
            if let Some(error) = self.failure {
                return Err(error);
            }
            Ok(self
                .outcomes
                .lock()
                .unwrap()
                .get(&password_hash)
                .copied()
                .unwrap_or(PasswordVerification::Mismatched))
        }
    }

    fn record(
        hash: &str,
        status: MemoryV1CredentialStatus,
        revision: u64,
    ) -> MemoryV1CredentialRecord {
        MemoryV1CredentialRecord::new(USER, hash.to_owned(), status, revision)
    }

    fn authenticator(
        repository: Arc<FakeCredentialRepository>,
        verifier: Arc<StubPasswordVerifier>,
    ) -> MemoryV1CredentialAuthenticator {
        MemoryV1CredentialAuthenticator::with_components(repository, None, verifier)
    }

    #[test]
    fn fixed_dummy_is_a_legal_argon2id_phc_and_production_constructors_share_budget() {
        assert!(argon2::password_hash::PasswordHash::new(DUMMY_PASSWORD_HASH).is_ok());
        assert_eq!(
            super::verify_argon2id("fixture", DUMMY_PASSWORD_HASH),
            PasswordVerification::Mismatched
        );
        let first =
            MemoryV1CredentialAuthenticator::new(Arc::new(FakeCredentialRepository::default()));
        let second =
            MemoryV1CredentialAuthenticator::new(Arc::new(FakeCredentialRepository::default()));
        assert!(Arc::ptr_eq(
            &first.password_verifier,
            &second.password_verifier
        ));
        assert!(Arc::ptr_eq(
            &first.password_verifier,
            &shared_password_verifier()
        ));

        let credentials = Arc::new(
            MemoryV1FileCredentials::from_json(&format!(
                r#"{{"version":1,"credentials":[{{"identifier":"alice","userId":"1a2b3c4d-1111-4111-8111-111111111111","passwordHash":"{DUMMY_PASSWORD_HASH}","status":"active","revision":1}}]}}"#
            ))
            .unwrap(),
        );
        let configured = MemoryV1CredentialAuthenticator::from_file_credentials(credentials);
        assert!(Arc::ptr_eq(
            &first.password_verifier,
            &configured.password_verifier
        ));
    }

    #[tokio::test]
    async fn unknown_and_inactive_credentials_each_run_only_one_dummy_verification() {
        let unknown_repository = Arc::new(FakeCredentialRepository::default());
        let unknown_verifier = Arc::new(StubPasswordVerifier::default());
        unknown_verifier.outcomes.lock().unwrap().insert(
            DUMMY_PASSWORD_HASH.to_owned(),
            PasswordVerification::Matched,
        );
        assert_eq!(
            authenticator(unknown_repository.clone(), unknown_verifier.clone())
                .authenticate("alice", "submitted")
                .await,
            Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
        );
        assert_eq!(unknown_repository.lookups.load(Ordering::SeqCst), 1);
        assert_eq!(
            unknown_verifier.seen_hashes.lock().unwrap().as_slice(),
            &[DUMMY_PASSWORD_HASH.to_owned()]
        );

        let inactive_repository = Arc::new(FakeCredentialRepository {
            record: Some(record("stored-phc", MemoryV1CredentialStatus::Disabled, 1)),
            ..Default::default()
        });
        let inactive_verifier = Arc::new(StubPasswordVerifier::default());
        inactive_verifier.outcomes.lock().unwrap().extend([
            ("stored-phc".to_owned(), PasswordVerification::Matched),
            (
                DUMMY_PASSWORD_HASH.to_owned(),
                PasswordVerification::Matched,
            ),
        ]);
        assert_eq!(
            authenticator(inactive_repository, inactive_verifier.clone())
                .authenticate("alice", "submitted")
                .await,
            Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
        );
        assert_eq!(
            inactive_verifier.seen_hashes.lock().unwrap().as_slice(),
            &[DUMMY_PASSWORD_HASH.to_owned()]
        );
    }

    #[tokio::test]
    async fn active_valid_phc_runs_once_for_success_or_password_mismatch() {
        let good_repository = Arc::new(FakeCredentialRepository {
            record: Some(record("valid-phc", MemoryV1CredentialStatus::Active, 3)),
            ..Default::default()
        });
        let good_verifier = Arc::new(StubPasswordVerifier::default());
        good_verifier
            .outcomes
            .lock()
            .unwrap()
            .insert("valid-phc".to_owned(), PasswordVerification::Matched);
        let result = authenticator(good_repository, good_verifier.clone())
            .authenticate("alice", "submitted")
            .await
            .unwrap();
        assert_eq!(result.user_id(), USER);
        assert_eq!(result.credential_revision(), 3);
        assert_eq!(
            good_verifier.seen_hashes.lock().unwrap().as_slice(),
            &["valid-phc".to_owned()]
        );

        let wrong_repository = Arc::new(FakeCredentialRepository {
            record: Some(record("valid-phc", MemoryV1CredentialStatus::Active, 3)),
            ..Default::default()
        });
        let wrong_verifier = Arc::new(StubPasswordVerifier::default());
        wrong_verifier
            .outcomes
            .lock()
            .unwrap()
            .insert("valid-phc".to_owned(), PasswordVerification::Mismatched);
        assert_eq!(
            authenticator(wrong_repository, wrong_verifier.clone())
                .authenticate("alice", "submitted")
                .await,
            Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
        );
        assert_eq!(
            wrong_verifier.seen_hashes.lock().unwrap().as_slice(),
            &["valid-phc".to_owned()]
        );
    }

    #[tokio::test]
    async fn malformed_hash_uses_dummy_and_dummy_match_never_authenticates() {
        let repository = Arc::new(FakeCredentialRepository {
            record: Some(record("malformed-phc", MemoryV1CredentialStatus::Active, 1)),
            ..Default::default()
        });
        let verifier = Arc::new(StubPasswordVerifier::default());
        verifier.outcomes.lock().unwrap().extend([
            (
                "malformed-phc".to_owned(),
                PasswordVerification::InvalidHash,
            ),
            (
                DUMMY_PASSWORD_HASH.to_owned(),
                PasswordVerification::Matched,
            ),
        ]);
        assert_eq!(
            authenticator(repository, verifier.clone())
                .authenticate("alice", "submitted")
                .await,
            Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
        );
        assert_eq!(
            verifier.seen_hashes.lock().unwrap().as_slice(),
            &["malformed-phc".to_owned(), DUMMY_PASSWORD_HASH.to_owned()]
        );
    }

    #[tokio::test]
    async fn empty_and_oversized_passwords_reject_before_lookup_or_hashing() {
        for password in ["".to_owned(), "x".repeat(1025)] {
            let repository = Arc::new(FakeCredentialRepository::default());
            let verifier = Arc::new(StubPasswordVerifier::default());
            assert_eq!(
                authenticator(repository.clone(), verifier.clone())
                    .authenticate("alice", &password)
                    .await,
                Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
            );
            assert_eq!(repository.lookups.load(Ordering::SeqCst), 0);
            assert!(verifier.seen_hashes.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn password_verifier_overload_maps_to_unavailable() {
        let repository = Arc::new(FakeCredentialRepository {
            record: Some(record("valid-phc", MemoryV1CredentialStatus::Active, 1)),
            ..Default::default()
        });
        let verifier = Arc::new(StubPasswordVerifier {
            failure: Some(PasswordVerificationError::Saturated),
            ..Default::default()
        });
        let auth = authenticator(repository, verifier);
        assert_eq!(
            auth.authenticate_detailed("alice", "submitted").await,
            Err(AuthenticationFailure::Saturated)
        );
        assert_eq!(
            auth.authenticate("alice", "submitted").await,
            Err(MemoryV1CredentialAuthenticationError::Unavailable)
        );
    }

    #[tokio::test]
    async fn verifier_is_nonqueueing_and_keeps_permit_after_cancellation() {
        use std::sync::atomic::AtomicBool;

        let verifier = BoundedPasswordHashVerifier::with_capacity(1, 0, Duration::from_secs(5));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let finished = Arc::new(AtomicBool::new(false));
        let worker = tokio::spawn({
            let verifier = verifier.clone();
            let finished = finished.clone();
            async move {
                verifier
                    .run_blocking(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        finished.store(true, Ordering::Release);
                        PasswordVerification::Matched
                    })
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("blocking verifier start timed out")
            .expect("blocking verifier start signal was dropped");
        worker.abort();
        assert!(matches!(worker.await, Err(error) if error.is_cancelled()));

        let second_work_ran = Arc::new(AtomicUsize::new(0));
        let second_work_ran_in_job = second_work_ran.clone();
        assert_eq!(
            verifier
                .run_blocking(move || {
                    second_work_ran_in_job.fetch_add(1, Ordering::SeqCst);
                    PasswordVerification::Matched
                })
                .await,
            Err(PasswordVerificationError::Saturated)
        );
        assert_eq!(second_work_ran.load(Ordering::SeqCst), 0);

        let permit_waiter = tokio::spawn({
            let permits = verifier.permits.clone();
            async move { permits.acquire_owned().await.unwrap() }
        });
        release_tx.send(()).unwrap();
        let permit = permit_waiter.await.unwrap();
        assert!(finished.load(Ordering::Acquire));
        drop(permit);
    }

    #[tokio::test]
    async fn bounded_waiters_admit_bursts_and_release_cancelled_capacity() {
        let verifier = BoundedPasswordHashVerifier::with_capacity(1, 1, Duration::from_secs(5));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let worker = tokio::spawn({
            let verifier = verifier.clone();
            async move {
                verifier
                    .run_blocking(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        PasswordVerification::Matched
                    })
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .unwrap()
            .unwrap();

        let cancelled = tokio::spawn({
            let verifier = verifier.clone();
            async move {
                verifier
                    .run_blocking(|| PasswordVerification::Matched)
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while verifier.waiters.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let forbidden_work = Arc::new(AtomicUsize::new(0));
        let forbidden_work_in_job = forbidden_work.clone();
        assert_eq!(
            verifier
                .run_blocking(move || {
                    forbidden_work_in_job.fetch_add(1, Ordering::SeqCst);
                    PasswordVerification::Matched
                })
                .await,
            Err(PasswordVerificationError::Saturated)
        );
        assert_eq!(forbidden_work.load(Ordering::SeqCst), 0);
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert_eq!(verifier.waiters.available_permits(), 1);

        let queued = tokio::spawn({
            let verifier = verifier.clone();
            async move {
                verifier
                    .run_blocking(|| PasswordVerification::Mismatched)
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while verifier.waiters.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        release_tx.send(()).unwrap();
        assert_eq!(worker.await.unwrap(), Ok(PasswordVerification::Matched));
        assert_eq!(queued.await.unwrap(), Ok(PasswordVerification::Mismatched));
        assert_eq!(verifier.waiters.available_permits(), 1);
        assert_eq!(verifier.permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn waiter_deadline_rejects_without_starting_work() {
        let verifier = BoundedPasswordHashVerifier::with_capacity(1, 1, Duration::from_millis(25));
        let held = verifier.permits.clone().acquire_owned().await.unwrap();
        let started = Arc::new(AtomicUsize::new(0));
        let started_in_job = started.clone();
        assert_eq!(
            verifier
                .run_blocking(move || {
                    started_in_job.fetch_add(1, Ordering::SeqCst);
                    PasswordVerification::Matched
                })
                .await,
            Err(PasswordVerificationError::Saturated)
        );
        assert_eq!(started.load(Ordering::SeqCst), 0);
        assert_eq!(verifier.waiters.available_permits(), 1);
        drop(held);
        assert_eq!(verifier.permits.available_permits(), 1);
    }

    #[test]
    fn public_authenticator_works_without_a_tokio_runtime_and_respects_capacity() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        fn ready<F: Future>(future: F) -> F::Output {
            let mut future = std::pin::pin!(future);
            match future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(output) => output,
                Poll::Pending => panic!("non-Tokio verifier must not create an async waiter"),
            }
        }

        let verifier = Arc::new(BoundedPasswordHashVerifier::with_capacity(
            1,
            1,
            Duration::from_secs(5),
        ));
        let repository = Arc::new(FakeCredentialRepository {
            record: Some(record(
                &crate::auth::hash_password("correct").unwrap(),
                MemoryV1CredentialStatus::Active,
                1,
            )),
            ..Default::default()
        });
        let auth =
            MemoryV1CredentialAuthenticator::with_components(repository, None, verifier.clone());
        assert_eq!(
            ready(auth.authenticate("alice", "correct"))
                .unwrap()
                .user_id(),
            USER
        );
        assert_eq!(
            ready(auth.authenticate("alice", "wrong")),
            Err(MemoryV1CredentialAuthenticationError::InvalidCredentials)
        );
        let held = verifier.permits.clone().try_acquire_owned().unwrap();
        assert_eq!(
            ready(auth.authenticate("alice", "correct")),
            Err(MemoryV1CredentialAuthenticationError::Unavailable)
        );
        drop(held);
        assert_eq!(verifier.permits.available_permits(), 1);
    }

    #[test]
    fn tokio_runtime_without_time_driver_fails_closed_only_when_waiting() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let verifier = BoundedPasswordHashVerifier::with_capacity(1, 1, Duration::from_secs(5));
        let held = verifier.permits.clone().try_acquire_owned().unwrap();
        assert_eq!(
            runtime.block_on(verifier.run_blocking(|| PasswordVerification::Matched)),
            Err(PasswordVerificationError::WorkerFailed)
        );
        assert_eq!(verifier.waiters.available_permits(), 1);
        drop(held);
        assert_eq!(
            runtime.block_on(verifier.run_blocking(|| PasswordVerification::Matched)),
            Ok(PasswordVerification::Matched)
        );
        assert_eq!(verifier.permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn verifier_worker_panic_releases_its_permit() {
        let verifier = BoundedPasswordHashVerifier::with_permits(1);
        assert_eq!(
            verifier
                .run_blocking(|| panic!("controlled verifier panic"))
                .await,
            Err(PasswordVerificationError::WorkerFailed)
        );
        let permit = verifier
            .permits
            .clone()
            .try_acquire_owned()
            .expect("worker panic released the permit");
        drop(permit);
    }
}
