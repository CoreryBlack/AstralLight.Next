//! Public SDK contract tests. Each test owns its loopback listener and in-memory ledger.
//! These fixtures do not exercise production identity, durable storage or a cluster.
mod fixture;
mod transport;

use astral_sdk::{
    AccessToken, PreparedUnifiedWriteError, SdkBusinessReadError, SdkBusinessReadResult,
    SdkWriteExecutionError, UnifiedReadContext, UnifiedWriteRecoveryClaimError,
};
use astral_sdk_axum::{
    ApplicationBinding, UnifiedBusinessClient, UnifiedBusinessError, UnifiedRequestBuildError,
    UnifiedRequestBuildInput,
};
use astral_sdk_contracts::{
    SignedUnifiedSdkBusinessReadRequest, UnifiedResourceFacts,
    UnifiedSdkBusinessRecoveryObservation,
};
use axum::http::{request::Parts, Request};
use fixture::{Claims, Fault, Harness, APP, CAPACITY};
use std::time::Duration;

fn parts(method: &str, path: &str) -> Parts {
    Request::builder()
        .method(method)
        .uri(path)
        .body(())
        .unwrap()
        .into_parts()
        .0
}

fn input<'a>(
    h: &'a Harness,
    parts: &'a Parts,
    facts: &'a UnifiedResourceFacts,
    op: &'a str,
) -> UnifiedRequestBuildInput<'a> {
    UnifiedRequestBuildInput {
        parts,
        facts,
        operation_id: op,
        actor: &h.actor,
    }
}

async fn read(
    h: &Harness,
    path: &str,
    facts: &UnifiedResourceFacts,
    op: &str,
) -> Result<SdkBusinessReadResult, UnifiedBusinessError> {
    h.api()
        .read(input(h, &parts("GET", path), facts, op), b"", b"", 65536)
        .await
}

type WriteResult = Result<UnifiedSdkBusinessRecoveryObservation, UnifiedBusinessError>;
const BUDGET: Duration = Duration::from_secs(2);

async fn update(h: &Harness, facts: &UnifiedResourceFacts, op: &str) -> WriteResult {
    h.api()
        .write(
            input(h, &parts("PUT", "/records/1"), facts, op),
            b"",
            b"",
            &h.claims,
            BUDGET,
        )
        .await
}

async fn send_frame(h: &Harness, op: &str, body: &[u8]) -> WriteResult {
    if !(1..=4096).contains(&body.len()) {
        return Err(UnifiedRequestBuildError::RouteMismatch.into());
    }
    let facts = h.owner.lock().unwrap().stream("1", "frame");
    h.api()
        .write(
            input(h, &parts("POST", "/streams/1/frames"), &facts, op),
            body,
            b"",
            &h.claims,
            BUDGET,
        )
        .await
}

fn assert_denied(result: WriteResult) {
    assert!(matches!(
        result,
        Err(UnifiedBusinessError::Write(
            PreparedUnifiedWriteError::Execution {
                source: SdkWriteExecutionError::Denied { .. },
                ..
            }
        ))
    ));
}

fn assert_receipt(h: &Harness, op: &str, facts: &UnifiedResourceFacts, parts: Parts) {
    let digest = h
        .binding
        .build_unified_request(input(h, &parts, facts, op))
        .unwrap()
        .facts_digest()
        .unwrap();
    let original = h.claims.load(APP, op);
    let owner = h.owner.lock().unwrap();
    let receipt = owner.receipt(&h.actor.subject.subject, op).unwrap();
    assert_eq!(receipt.request_digest, original.request_digest);
    assert_eq!(receipt.facts_digest, digest);
    assert!(owner.receipt("actor-b", op).is_none());
}

#[tokio::test]
async fn frame_target_actor_and_exact_payload_are_bound_until_delivery() {
    let h = Harness::start().await;
    let first = h.owner.lock().unwrap().stream("1", "frame");
    let second = h.owner.lock().unwrap().stream("2", "frame");
    assert!(read(&h, "/streams/1/open", &first, "bad-type")
        .await
        .is_err());
    assert!(read(&h, "/streams/2/frames", &first, "bad-target")
        .await
        .is_err());
    assert!(send_frame(&h, "empty", b"").await.is_err());
    assert!(send_frame(&h, "too-large", &[0; 4097]).await.is_err());
    assert_eq!(h.calls(), 0);
    let payload = b"\x00binary\xff";
    assert_eq!(
        send_frame(&h, "once", payload).await.unwrap().operation_id,
        "once"
    );
    for (data, expected) in [
        (
            payload.as_slice(),
            UnifiedWriteRecoveryClaimError::AlreadyExists,
        ),
        (
            b"other".as_slice(),
            UnifiedWriteRecoveryClaimError::Conflict,
        ),
    ] {
        assert!(matches!(send_frame(&h, "once", data).await,
            Err(UnifiedBusinessError::Write(PreparedUnifiedWriteError::Recovery { source, .. })) if source == expected));
    }
    assert_eq!(h.calls(), 1);
    assert_receipt(&h, "once", &first, parts("POST", "/streams/1/frames"));
    for (path, facts, expected) in [
        ("/streams/1/frames", &first, vec![payload.to_vec()]),
        ("/streams/2/frames", &second, vec![]),
    ] {
        let result = read(&h, path, facts, "out").await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<Vec<u8>>>(&result.body).unwrap(),
            expected
        );
    }
    h.owner.lock().unwrap().revoke();
    assert!(matches!(
        read(&h, "/streams/1/frames", &first, "stale").await,
        Err(UnifiedBusinessError::Read(
            SdkBusinessReadError::Denied { .. }
        ))
    ));
    assert_denied(send_frame(&h, "revoked", b"blocked").await);
    assert_eq!(h.owner.lock().unwrap().effects(), 1);
}

#[tokio::test]
async fn unavailability_denial_and_backpressure_do_not_enqueue() {
    let h = Harness::start().await;
    h.fault(Fault::Unavailable);
    assert!(matches!(
        send_frame(&h, "pending", b"pending").await,
        Err(UnifiedBusinessError::Write(
            PreparedUnifiedWriteError::Execution {
                source: SdkWriteExecutionError::Unknown,
                ..
            }
        ))
    ));
    h.fault(Fault::Deny);
    assert_denied(send_frame(&h, "denied", b"denied").await);
    h.fault(Fault::None);
    assert_eq!(h.owner.lock().unwrap().effects(), 0);
    for n in 0..CAPACITY {
        send_frame(&h, &format!("op-{n}"), b"data").await.unwrap();
    }
    assert_denied(send_frame(&h, "overflow", b"data").await);
    assert_eq!(h.owner.lock().unwrap().effects(), CAPACITY);
    h.owner.lock().unwrap().acknowledge();
    assert!(send_frame(&h, "op-0", b"data").await.is_err());
    send_frame(&h, "next", b"data").await.unwrap();
    assert_eq!(h.owner.lock().unwrap().effects(), CAPACITY + 1);
}

#[tokio::test]
async fn lost_reply_allows_only_authenticated_original_claim_recovery() {
    let h = Harness::start().await;
    h.fault(Fault::DropAfterCommit);
    let Err(UnifiedBusinessError::Write(err)) = send_frame(&h, "original", b"once").await else {
        panic!("expected unknown")
    };
    let claim = h.claims.load(APP, "original");
    assert_eq!(err.recovery_claim(), &claim);
    h.fault(Fault::None);
    let token = &h.actor.gateway_access_token;
    assert_eq!(
        claim.observe(&h.client, token).await.unwrap().operation_id,
        "original"
    );
    for operation in [true, false] {
        let mut other = claim.clone();
        let digest = if operation {
            &mut other.operation_digest
        } else {
            &mut other.request_digest
        };
        *digest = "a".repeat(64);
        assert!(other.observe(&h.client, token).await.is_err());
    }
    assert!(claim
        .observe(&h.client, &AccessToken::new("other").unwrap())
        .await
        .is_err());
    let calls = h.calls();
    assert!(send_frame(&h, "original", b"once").await.is_err());
    assert_eq!(h.calls(), calls);
    assert_eq!(h.owner.lock().unwrap().effects(), 1);
}

#[tokio::test]
async fn stale_object_and_collection_cannot_cross_tenants() {
    let h = Harness::start().await;
    let (object, scope, other) = {
        let owner = h.owner.lock().unwrap();
        (owner.record(), owner.scope("1"), owner.scope("2"))
    };
    let path = "/scopes/1/records";
    assert_eq!(read(&h, path, &scope, "list").await.unwrap().body, b"[1]");
    assert!(read(&h, path, &object, "wrong-kind").await.is_err());
    assert!(matches!(
        read(&h, "/scopes/2/records", &other, "wrong-tenant").await,
        Err(UnifiedBusinessError::Read(
            SdkBusinessReadError::Denied { .. }
        ))
    ));
    h.owner.lock().unwrap().move_to_foreign_scope();
    assert!(matches!(
        read(&h, path, &scope, "stale").await,
        Err(UnifiedBusinessError::Read(
            SdkBusinessReadError::Denied { .. }
        ))
    ));
    assert_denied(update(&h, &object, "moved").await);
    let current = h.owner.lock().unwrap().scope("1");
    assert_eq!(
        read(&h, path, &current, "current").await.unwrap().body,
        b"[]"
    );
    let foreign = h.owner.lock().unwrap().record();
    assert_denied(update(&h, &foreign, "foreign").await);
    assert_eq!(h.owner.lock().unwrap().effects(), 0);
}

#[tokio::test]
async fn concurrent_attempts_share_one_claim_and_one_effect() {
    let h = Harness::start().await;
    let facts = h.owner.lock().unwrap().record();
    let (a, b) = tokio::join!(update(&h, &facts, "op"), update(&h, &facts, "op"));
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(h.calls(), 1);
    assert_receipt(&h, "op", &facts, parts("PUT", "/records/1"));
    let claim = h.claims.load(APP, "op");
    assert!(claim
        .observe(&h.client, &h.actor.gateway_access_token)
        .await
        .is_ok());
    let owner = h.owner.lock().unwrap();
    assert_eq!(owner.record().revision, 2);
    assert_eq!(owner.scope("1").revision, 2);
    assert_eq!(owner.effects(), 1);
}

#[tokio::test]
async fn independent_claim_stores_cannot_duplicate_the_original_effect() {
    let h = Harness::start().await;
    send_frame(&h, "op", b"data").await.unwrap();
    let prior = h.claims.load(APP, "op");
    let facts = h.owner.lock().unwrap().stream("1", "frame");
    let second = Claims::default();
    assert_denied(
        h.api()
            .write(
                input(&h, &parts("POST", "/streams/1/frames"), &facts, "op"),
                b"data",
                b"",
                &second,
                BUDGET,
            )
            .await,
    );
    assert_eq!(h.calls(), 2);
    let duplicate = second.load(APP, "op");
    assert_eq!(duplicate.operation_digest, prior.operation_digest);
    assert_ne!(duplicate.request_digest, prior.request_digest);
    assert!(duplicate
        .observe(&h.client, &h.actor.gateway_access_token)
        .await
        .is_err());
    prior
        .observe(&h.client, &h.actor.gateway_access_token)
        .await
        .unwrap();
    assert_eq!(h.owner.lock().unwrap().effects(), 1);
}

#[tokio::test]
async fn malformed_responses_never_trigger_a_second_effect() {
    for fault in [
        Fault::Deny,
        Fault::Unavailable,
        Fault::BadSignature,
        Fault::WrongTrace,
        Fault::DropAfterCommit,
    ] {
        let h = Harness::start().await;
        let facts = h.owner.lock().unwrap().record();
        let scope = h.owner.lock().unwrap().scope("1");
        h.fault(fault);
        if fault != Fault::DropAfterCommit {
            let result = read(&h, "/scopes/1/records", &scope, "read").await;
            if fault == Fault::Deny {
                assert!(matches!(
                    result,
                    Err(UnifiedBusinessError::Read(
                        SdkBusinessReadError::Denied { .. }
                    ))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(UnifiedBusinessError::Read(
                        SdkBusinessReadError::Pending { .. }
                    ))
                ));
            }
        }
        let result = update(&h, &facts, "change").await;
        if fault == Fault::Deny {
            assert_denied(result);
        } else {
            assert!(matches!(
                result,
                Err(UnifiedBusinessError::Write(
                    PreparedUnifiedWriteError::Execution {
                        source: SdkWriteExecutionError::Unknown,
                        ..
                    }
                ))
            ));
        }
        h.fault(Fault::None);
        let claim = h.claims.load(APP, "change");
        let committed = matches!(
            fault,
            Fault::BadSignature | Fault::WrongTrace | Fault::DropAfterCommit
        );
        assert_eq!(
            claim
                .observe(&h.client, &h.actor.gateway_access_token)
                .await
                .is_ok(),
            committed
        );
        let calls = h.calls();
        assert!(update(&h, &facts, "change").await.is_err());
        assert_eq!(h.calls(), calls);
        let owner = h.owner.lock().unwrap();
        assert_eq!(owner.effects(), usize::from(committed));
        assert_eq!(owner.record().revision, 1 + u64::from(committed));
    }
}

#[tokio::test]
async fn replayed_read_is_not_a_second_admission() {
    let h = Harness::start().await;
    let facts = h.owner.lock().unwrap().scope("1");
    let path = "/scopes/1/records";
    let request = h
        .binding
        .build_unified_request(input(&h, &parts("GET", path), &facts, "once"))
        .unwrap();
    let signed = SignedUnifiedSdkBusinessReadRequest::sign(&h.app_key, request).unwrap();
    let execute = || {
        h.client.execute_unified_business_read(
            &signed,
            &h.actor.gateway_access_token,
            UnifiedReadContext {
                app_id: APP,
                subject: &h.actor.subject,
                session_token_id: &h.actor.session_token_id,
                method: "GET",
                path_and_query: path,
                action: "read",
                body: b"",
            },
            4096,
        )
    };
    assert_eq!(execute().await.unwrap().body, b"[1]");
    assert!(matches!(
        execute().await,
        Err(SdkBusinessReadError::Denied { .. })
    ));
    assert_eq!(h.calls(), 2);
}

#[tokio::test]
async fn signing_identity_token_subject_and_session_are_independently_required() {
    for mismatch in ["app-key", "token", "actor", "session"] {
        let mut h = Harness::start().await;
        let facts = h.owner.lock().unwrap().record();
        let scope = h.owner.lock().unwrap().scope("1");
        let binding = match mismatch {
            "app-key" => Some(
                ApplicationBinding::new(
                    fixture::manifest().into(),
                    "application".into(),
                    fixture::key(),
                )
                .unwrap(),
            ),
            "token" => {
                h.actor.gateway_access_token = AccessToken::new("wrong").unwrap();
                None
            }
            "actor" => {
                h.actor.subject.subject.push('x');
                None
            }
            "session" => {
                h.actor.session_token_id.push('x');
                None
            }
            _ => unreachable!(),
        };
        let client = UnifiedBusinessClient {
            binding: binding.as_ref().unwrap_or(&h.binding),
            client: &h.client,
        };
        let read = client
            .read(
                input(&h, &parts("GET", "/scopes/1/records"), &scope, "read"),
                b"",
                b"",
                4096,
            )
            .await;
        let write = client
            .write(
                input(&h, &parts("PUT", "/records/1"), &facts, "write"),
                b"",
                b"",
                &h.claims,
                BUDGET,
            )
            .await;
        if matches!(mismatch, "actor" | "session") {
            assert!(matches!(
                read,
                Err(UnifiedBusinessError::Read(
                    SdkBusinessReadError::Denied { .. }
                ))
            ));
            assert_denied(write);
        } else {
            assert!(matches!(
                read,
                Err(UnifiedBusinessError::Read(
                    SdkBusinessReadError::Pending { .. }
                ))
            ));
            assert!(matches!(
                write,
                Err(UnifiedBusinessError::Write(
                    PreparedUnifiedWriteError::Execution {
                        source: SdkWriteExecutionError::Unknown,
                        ..
                    }
                ))
            ));
        }
        assert_eq!(h.calls(), 2);
        assert_eq!(h.owner.lock().unwrap().effects(), 0);
    }
}
