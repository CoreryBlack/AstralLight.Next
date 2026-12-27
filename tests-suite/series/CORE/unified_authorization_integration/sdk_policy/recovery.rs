//! Test transport only. Deliver the exact same broker-confirmed WAL frame
//! to two independent, already running composite nodes. No private key or
//! SQL address is sent in the handoff.
use astral_db::{
    unified_sdk_business_operation::UnifiedSdkBusinessOperationStore, UnifiedDatabaseAuthority,
};
use astral_generation::{recovery::probe::Event, Id};
use astral_trustgraph::service::unified_bootstrap_authority::reconcile_sdk_dispatch;
use std::{env, fs, path::Path, time::Duration};
use tokio::time::sleep;

fn publish(name: &str, bytes: &[u8]) {
    let tmp = format!("{name}.new");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(tmp, name).unwrap();
}
pub(super) async fn run(node: String, mut events: tokio::sync::mpsc::Receiver<Event>) {
    let Some(Event::Attached(weak)) = events.recv().await else {
        panic!("missing control")
    };
    // The rendezvous directory carries no cross-node authorization. The
    // receiving services consume their own broker deliveries.
    use futures_util::StreamExt;
    use lapin::{
        options::{BasicPublishOptions, QueueDeclareOptions},
        BasicProperties, Confirmation, Connection, ConnectionProperties,
    };
    let control = weak.upgrade().unwrap();
    let broker = Connection::connect(
        &env::var("RABBITMQ_URL").unwrap(),
        ConnectionProperties::default(),
    )
    .await
    .unwrap();
    let ch = broker.create_channel().await.unwrap();
    let queue = |peer: &str| {
        format!(
            "aad.recovery.{}.{}",
            hex::encode(control.cluster().cluster_id()),
            peer
        )
    };
    for peer in ["composite-b", "composite-c"] {
        ch.queue_declare(
            queue(peer).into(),
            QueueDeclareOptions {
                durable: true,
                ..Default::default()
            },
            Default::default(),
        )
        .await
        .unwrap();
    }
    if node == "composite-a" {
        let Some(Event::Confirmed(id, wire)) = events.recv().await else {
            return;
        };
        ch.confirm_select(Default::default()).await.unwrap();
        for peer in ["composite-b", "composite-c"] {
            let confirm = ch
                .basic_publish(
                    "".into(),
                    queue(peer).into(),
                    BasicPublishOptions {
                        mandatory: true,
                        ..Default::default()
                    },
                    &wire,
                    BasicProperties::default()
                        .with_delivery_mode(2)
                        .with_message_id(id.clone().into()),
                )
                .await
                .unwrap()
                .await
                .unwrap();
            assert!(matches!(confirm, Confirmation::Ack(None)));
        }
        publish("intent-id", id.as_bytes());
        publish("intent-wire", &wire);
        return;
    }
    while !Path::new("request-review").exists() {
        sleep(Duration::from_millis(10)).await;
    }
    let mut consumer = ch
        .basic_consume(
            queue(&node).into(),
            "".into(),
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    let delivery = consumer.next().await.unwrap().unwrap();
    let id = delivery
        .properties
        .message_id()
        .as_ref()
        .unwrap()
        .as_str()
        .to_owned();
    let wire = &delivery.data;
    let server =
        uuid::Uuid::parse_str(&env::var("ASTRAL_SDK_BUSINESS_SERVER_ID").unwrap()).unwrap();
    let writer = UnifiedDatabaseAuthority::new(
        Id::from_bytes(*server.as_bytes()),
        env::var("ASTRAL_SDK_BUSINESS_DATABASE_NAME").unwrap(),
    )
    .unwrap();
    let pool = sqlx::MySqlPool::connect(&env::var("ASTRAL_SDK_BUSINESS_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let ledger = UnifiedSdkBusinessOperationStore::open(&pool, &writer, Duration::from_secs(5))
        .await
        .unwrap();
    // Keep valid JSON and all the original signature bytes.
    let mut changed: serde_json::Value = serde_json::from_slice(wire).unwrap();
    changed["payload"]["payload"]["Effect"]["dispatch"]["operation"] =
        serde_json::json!("different-operation");
    let changed = serde_json::to_vec(&changed).unwrap();
    assert!(reconcile_sdk_dispatch(&control, &ledger, &id, &changed)
        .await
        .is_err());
    let result = tokio::time::timeout(Duration::from_secs(36), async {
        for _ in 0..12 {
            match reconcile_sdk_dispatch(&control, &ledger, &id, wire).await {
                Ok(r) => return r,
                Err(e) => {
                    eprintln!("pending original observation {e}");
                    sleep(Duration::from_millis(350)).await;
                }
            }
        }
        panic!("observation unresolved")
    })
    .await
    .unwrap();
    assert_eq!(
        reconcile_sdk_dispatch(&control, &ledger, &id, wire)
            .await
            .unwrap(),
        result
    );
    let book = control.cluster().barrier().await.unwrap();
    assert_eq!(book.settlement(&result.key), Some(&result));
    assert_ne!(control.cluster().instance(), result.owner);
    assert_eq!(
        book.check_unreconciled(result.operation_slot),
        Err(astral_generation::Error::Conflict)
    );
    assert!(delivery.ack(Default::default()).await.unwrap());
    let value = serde_json::json!({"reader":control.cluster().instance(),"result":result});
    publish(
        &format!("review-{node}"),
        &serde_json::to_vec(&value).unwrap(),
    );
    incident::run(&control, &result, &node).await;
}

#[path = "incident.rs"]
mod incident;
