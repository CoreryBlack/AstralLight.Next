//! Optional second physical host for the real composite service. The caller
//! forwards a private Unix socket, the B HTTP endpoint and the three fixture
//! services over SSH. The tests never execute a command supplied by a peer.
//! The controller supplies the B fixture, can disconnect its two isolated
//! persistence links, restore them after a denial and stop the process.
use super::{source_link::SourceLink, spawn, TemporaryFiles};
use std::{
    collections::BTreeMap,
    env,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    process::Command,
};
use uuid::Uuid;

const SOCKET: &str = "ASTRAL_UNIFIED_TEST_PAIR_SOCKET";
const RUN: &str = "ASTRAL_UNIFIED_TEST_PAIR_ID";
const PORT: &str = "ASTRAL_UNIFIED_TEST_PAIR_PORT";
const RECIPE: &str = "ASTRAL_UNIFIED_TEST_PAIR_RECIPE";
const FILES: [&str; 5] = [
    "ASTRAL_UNIFIED_ROLLBACK_SCHEDULE_FILE",
    "ASTRAL_UNIFIED_ROLLBACK_SIGNER_FILE",
    "ASTRAL_UNIFIED_SESSION_BARRIER_MANIFEST",
    "ASTRAL_UNIFIED_SESSION_FENCE_NODE_MANIFEST",
    "ASTRAL_UNIFIED_BOOTSTRAP_MANIFEST",
];
const MAX: usize = 1024 * 1024;

pub(super) fn coordinator() -> bool {
    env::var_os("ASTRAL_UNIFIED_TEST_PAIR_COORDINATOR").is_some_and(|v| v == "1")
}

pub(super) fn address() -> SocketAddr {
    let port: u16 = env::var(PORT).unwrap().parse().unwrap();
    assert!(port > 1024);
    (Ipv4Addr::LOCALHOST, port).into()
}

fn socket() -> PathBuf {
    let path = PathBuf::from(env::var_os(SOCKET).unwrap());
    assert!(path.is_absolute());
    let parent = std::fs::symlink_metadata(path.parent().unwrap()).unwrap();
    assert!(parent.is_dir() && parent.permissions().mode() & 0o077 == 0);
    path
}

pub(super) fn controller(tmp: &TemporaryFiles, variables: &[(String, String)]) -> Command {
    let mut settings = variables.iter().cloned().collect::<BTreeMap<_, _>>();
    // Each host independently supplies its loopback URLs. No database or
    // broker connection string, absolute path or process environment is sent.
    for key in [
        "DATABASE_URL",
        "ASTRAL_UNIFIED_DATABASE_URL",
        "ASTRAL_UNIFIED_WITNESS_DATABASE_URL",
        "RABBITMQ_URL",
    ] {
        settings.remove(key).unwrap();
    }
    for key in FILES {
        let value = settings.get_mut(key).unwrap();
        let path = PathBuf::from(&*value);
        assert_eq!(path.parent(), Some(tmp.0.as_path()));
        *value = hex::encode(std::fs::read(path).unwrap());
    }
    let encoded = serde_json::to_vec(&settings).unwrap();
    assert!(encoded.len() < MAX);
    tmp.write("b-fixture", &encoded);
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--nocapture",
            "--exact",
            "unified_initialization::process_runtime::paired::member",
        ])
        .env_clear()
        .env(SOCKET, socket())
        .env(RUN, env::var(RUN).unwrap())
        .env(RECIPE, "1");
    command
}

async fn supervise_peer(run: Uuid) {
    let mut peer = UnixStream::connect(socket()).await.unwrap();
    let mut id = [0; 16];
    peer.read_exact(&mut id).await.unwrap();
    assert!(id == *run.as_bytes());
    assert_eq!(
        peer.read_u8().await.unwrap(),
        u8::from(cfg!(debug_assertions))
    );
    let recipe = std::fs::read("b-fixture").unwrap();
    assert!(recipe.len() < MAX);
    peer.write_all(run.as_bytes()).await.unwrap();
    peer.write_u32(recipe.len().try_into().unwrap())
        .await
        .unwrap();
    peer.write_all(&recipe).await.unwrap();
    let mut stop =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).unwrap();
    tokio::select! {
        result = stop.recv() => { result.unwrap(); },
        _ = peer.read_u8() => panic!("member B stopped before shutdown"),
    }
    peer.write_u8(1).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 2);
}

fn local_settings(tmp: &TemporaryFiles, data: &[u8]) -> Vec<(String, String)> {
    let mut settings: BTreeMap<String, String> = serde_json::from_slice(data).unwrap();
    assert!(settings["APP_PROFILE"] == "test" && settings["METRICS_LISTEN_ADDR"].is_empty());
    assert!(settings.keys().all(|k| k.starts_with("ASTRAL_UNIFIED_")
        || k.starts_with("JWT_")
        || matches!(
            k.as_str(),
            "RUST_LOG"
                | "METRICS_LISTEN_ADDR"
                | "GATEWAY_HMAC_SECRET"
                | "CORS_ALLOWED_ORIGINS"
                | "APP_PROFILE"
                | "ASTRAL_MESSAGE_TRANSPORT"
                | "ASTRAL_REGION_ID"
                | "ASTRAL_NODE_ID"
        )));
    for key in FILES {
        let value = settings.get_mut(key).unwrap();
        *value = tmp
            .write(key, &hex::decode(&*value).unwrap())
            .display()
            .to_string();
    }
    for (prefix, field, name, server, required) in [
        (
            "ASTRAL_UNIFIED_TEST",
            "ASTRAL_UNIFIED_DATABASE_URL",
            "ASTRAL_UNIFIED_DATABASE_NAME",
            "ASTRAL_UNIFIED_DATABASE_SERVER_ID",
            "astral_rehearsal_",
        ),
        (
            "ASTRAL_WITNESS_TEST",
            "ASTRAL_UNIFIED_WITNESS_DATABASE_URL",
            "ASTRAL_UNIFIED_WITNESS_DATABASE_NAME",
            "ASTRAL_UNIFIED_WITNESS_SERVER_ID",
            "astral_witness_test_",
        ),
    ] {
        assert!(settings[name].starts_with(required));
        assert!(settings[name] == env::var(format!("{prefix}_DATABASE")).unwrap());
        assert!(settings[server] == env::var(format!("{prefix}_SERVER_UUID")).unwrap());
        let value = env::var(format!("{prefix}_DATABASE_URL")).unwrap();
        let url = reqwest::Url::parse(&value).ok().unwrap();
        assert!(
            url.scheme() == "mysql"
                && url.host_str() == Some("127.0.0.1")
                && url.path().strip_prefix('/') == Some(settings[name].as_str())
        );
        settings.insert(field.into(), value);
    }
    settings.insert(
        "DATABASE_URL".into(),
        settings["ASTRAL_UNIFIED_DATABASE_URL"].clone(),
    );
    let broker = env::var("ASTRAL_UNIFIED_TEST_AMQP_URL").unwrap();
    let url = reqwest::Url::parse(&broker).ok().unwrap();
    assert!(url.scheme() == "amqp" && url.host_str() == Some("127.0.0.1"));
    settings.insert("RABBITMQ_URL".into(), broker);
    settings.into_iter().collect()
}

const SUSPEND: u8 = 1;
const RESTORE: u8 = 2;

pub(super) async fn suspend(down: bool) {
    assert!(coordinator());
    let run = Uuid::parse_str(&env::var(RUN).unwrap()).unwrap();
    let operation = if down { SUSPEND } else { RESTORE };
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut cmd = UnixStream::connect(socket()).await.unwrap();
        cmd.write_all(run.as_bytes()).await.unwrap();
        cmd.write_u8(operation).await.unwrap();
        assert_eq!(cmd.read_u8().await.unwrap(), operation);
    })
    .await
    .expect("partner did not confirm isolation");
}

struct RecoveryLinks {
    source: SourceLink,
    witness: SourceLink,
    suspended: bool,
}

impl RecoveryLinks {
    async fn attach(vars: &mut [(String, String)]) -> Self {
        let mut endpoints = vars
            .iter_mut()
            .map(|(k, v)| (k.as_str(), v))
            .collect::<BTreeMap<_, _>>();
        let (source, witness) = tokio::join!(
            SourceLink::connect(endpoints["ASTRAL_UNIFIED_DATABASE_URL"]),
            SourceLink::connect(endpoints["ASTRAL_UNIFIED_WITNESS_DATABASE_URL"])
        );
        for key in ["DATABASE_URL", "ASTRAL_UNIFIED_DATABASE_URL"] {
            **endpoints.get_mut(key).unwrap() = source.url.clone();
        }
        **endpoints
            .get_mut("ASTRAL_UNIFIED_WITNESS_DATABASE_URL")
            .unwrap() = witness.url.clone();
        Self {
            source,
            witness,
            suspended: false,
        }
    }
    async fn control(&mut self, run: Uuid, mut command: UnixStream) {
        let mut id = [0; 16];
        command.read_exact(&mut id).await.unwrap();
        assert!(id == *run.as_bytes());
        let operation = command.read_u8().await.unwrap();
        assert_eq!(operation, if self.suspended { RESTORE } else { SUSPEND });
        self.suspended = !self.suspended;
        tokio::join!(
            self.source.suspend(self.suspended),
            self.witness.suspend(self.suspended)
        );
        command.write_u8(operation).await.unwrap();
    }
}

async fn serve_member(run: Uuid) {
    let path = socket();
    let listener = UnixListener::bind(&path).unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    stream.write_all(run.as_bytes()).await.unwrap();
    stream
        .write_u8(u8::from(cfg!(debug_assertions)))
        .await
        .unwrap();
    let mut id = [0; 16];
    stream.read_exact(&mut id).await.unwrap();
    assert!(id == *run.as_bytes());
    let length = stream.read_u32().await.unwrap() as usize;
    assert!((1..MAX).contains(&length));
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.unwrap();
    let tmp = TemporaryFiles::new();
    let mut vars = local_settings(&tmp, &bytes);
    let mut links = RecoveryLinks::attach(&mut vars).await;
    // Do not export any private fixture values from the partner.
    let masked = Arc::new(
        vars.iter()
            .filter(|(_, v)| v.len() > 12)
            .map(|(_, v)| v.clone())
            .collect(),
    );
    let mut member = spawn(&tmp, "composite-b", address(), &vars, masked);
    loop {
        tokio::select! {
            result = stream.read_u8() => {
                assert_eq!(result.unwrap(), 1);
                assert!(!links.suspended);
                break;
            },
            exit = member.child.wait() => panic!("partner exited early: {exit:?}"),
            control = listener.accept() => {
                tokio::time::timeout(Duration::from_secs(8), links.control(run, control.unwrap().0))
                    .await.expect("partner control timed out");
            }
        }
    }
    drop(listener);
    std::fs::remove_file(&path).unwrap();
    member.stop_graceful().await;
    stream.write_u8(2).await.unwrap();
    eprintln!("PAIRED member=b run={run} stopped=true");
}

#[tokio::test]
#[ignore = "requires a second host and a private SSH-forwarded socket"]
async fn member() {
    let run = Uuid::parse_str(&env::var(RUN).unwrap()).unwrap();
    assert!(!run.is_nil());
    tokio::time::timeout(Duration::from_secs(420), async {
        if env::var(RECIPE).as_deref() == Ok("1") {
            supervise_peer(run).await;
        } else {
            assert!(!coordinator());
            serve_member(run).await;
        }
    })
    .await
    .expect("paired service timed out");
}
