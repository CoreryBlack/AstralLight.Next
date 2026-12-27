//! Per-run Docker endpoints. Never take a restore target from the environment.
use super::*;
use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Command,
};

fn docker() -> Command {
    let mut cmd = Command::new("timeout");
    cmd.args(["65", "docker", "--host", "unix:///var/run/docker.sock"])
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST");
    cmd
}

pub(super) struct Container {
    id: String,
    addr: SocketAddr,
    password: String,
    root_password: String,
}

impl Drop for Container {
    fn drop(&mut self) {
        let result = docker().args(["rm", "-fv", &self.id]).output();
        if !result.is_ok_and(|r| r.status.success()) {
            eprintln!("cleanup failed for {}", self.id);
            if !std::thread::panicking() {
                panic!("container cleanup failed")
            }
        }
    }
}

impl Container {
    fn launch(database: Option<&str>, run: Uuid, binlog: bool) -> Self {
        let name = format!("al3a-{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        let root_password = Uuid::new_v4().simple().to_string();
        let port = if database.is_some() { 3306 } else { 5672 };
        let mut cmd = docker();
        cmd.args([
            "run",
            "--rm",
            "-d",
            "--pull=never",
            "--name",
            &name,
            "--label",
            &format!("al3a.run={run}"),
            if database.is_some() {
                "--memory=1280m"
            } else {
                "--memory=512m"
            },
            "--cpus=1",
            "--pids-limit=256",
            "--security-opt=no-new-privileges",
            "--publish",
            &format!("{}::{port}", Ipv4Addr::LOCALHOST),
        ]);
        if let Some(db) = database {
            let mut server_args: Vec<String> = Vec::new();
            if binlog {
                server_args.extend([
                    "--log-bin=orderlog".to_string(),
                    "--binlog-format=ROW".to_string(),
                    "--server-id=1".to_string(),
                ]);
            } else {
                server_args.push("--skip-log-bin".to_string());
            }
            server_args.extend([
                "--innodb-buffer-pool-size=64M".to_string(),
                "--max-connections=160".to_string(),
                "--table-open-cache=256".to_string(),
                "--table-definition-cache=400".to_string(),
                "--temptable-max-ram=64M".to_string(),
                "--innodb-redo-log-capacity=32M".to_string(),
                "--performance-schema=OFF".to_string(),
                "--mysqlx=OFF".to_string(),
            ]);
            cmd.env("MYSQL_ROOT_PASSWORD", &root_password)
                .env("MYSQL_PASSWORD", &password)
                .args([
                    "--tmpfs",
                    "/var/lib/mysql:rw,nosuid,nodev,noexec,size=384m",
                    "-e",
                    "MYSQL_ROOT_PASSWORD",
                    "-e",
                    "MYSQL_USER=fixture",
                    "-e",
                    "MYSQL_PASSWORD",
                    "-e",
                    &format!("MYSQL_DATABASE={db}"),
                    "mysql:8.0",
                ])
                .args(server_args);
        } else {
            cmd.env("RABBITMQ_DEFAULT_PASS", &password).args([
                "--tmpfs",
                "/var/lib/rabbitmq:rw,nosuid,nodev,noexec,size=192m",
                "-e",
                "RABBITMQ_DEFAULT_USER=fixture",
                "-e",
                "RABBITMQ_DEFAULT_PASS",
                "-e",
                "RABBITMQ_DEFAULT_VHOST=case3a",
                "-e",
                "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=+S 2:2",
                "rabbitmq:3-management",
            ]);
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "failed to launch {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let id = String::from_utf8(output.stdout).unwrap().trim().to_string();
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut server = Self {
            id,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            password,
            root_password,
        };
        let output = docker()
            .args(["port", &server.id, &format!("{port}/tcp")])
            .output()
            .unwrap();
        assert!(output.status.success());
        server.addr = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(server.addr.ip().is_loopback());
        server
    }

    fn url(&self, scheme: &str, addr: SocketAddr, db: &str) -> String {
        assert!(addr.ip().is_loopback());
        format!("{scheme}://fixture:{}@{addr}/{db}", self.password)
    }

    fn mysql_tool(&self, tool: &str) -> Command {
        let mut cmd = docker();
        cmd.env("MYSQL_PWD", &self.password).args([
            "exec",
            "-i",
            "-e",
            "MYSQL_PWD",
            &self.id,
            tool,
            "-ufixture",
        ]);
        cmd
    }
}

pub(in super::super) struct Database {
    server: Container,
    pub(in super::super) name: String,
    pub(in super::super) uuid: String,
    pub(in super::super) url: String,
    pub(in super::super) pool: MySqlPool,
}

impl Database {
    /// Separate an ephemeral trigger inspector from the restricted writer.
    /// The accounts exist only inside this run's disposable source container.
    pub(super) async fn mapping_accounts(&self) -> (String, MySqlPool) {
        assert_eq!(self.name, "astral_rehearsal_cluster");
        let user = format!("ut_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let password = Uuid::new_v4().simple().to_string();
        let inspector = format!("ui_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let inspection = Uuid::new_v4().simple().to_string();
        let grants = crate::mapping_writer_grants(&self.pool, &self.name, &user).await;
        let mut script = format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{password}';\n");
        for grant in grants {
            script.push_str(&grant);
            script.push_str(";\n");
        }
        script.push_str(&format!(
            "CREATE USER '{inspector}'@'%' IDENTIFIED BY '{inspection}';\nGRANT TRIGGER ON *.* TO '{inspector}'@'%';\n"
        ));
        let mut cmd = docker();
        let mut child = cmd
            .env("MYSQL_PWD", &self.server.root_password)
            .args([
                "exec",
                "-i",
                "-e",
                "MYSQL_PWD",
                &self.server.id,
                "mysql",
                "-uroot",
                "--batch",
                &self.name,
            ])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "isolated mapping grants were rejected"
        );
        let writer = format!(
            "mysql://{user}:{password}@{}/{}",
            self.server.addr, self.name
        );
        let observer = MySqlPool::connect(&format!(
            "mysql://{inspector}:{inspection}@{}/{}",
            self.server.addr, self.name
        ))
        .await
        .unwrap();
        (writer, observer)
    }

    async fn open(server: Container, name: &str) -> Self {
        let url = server.url("mysql", server.addr, name);
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Ok(pool) = MySqlPoolOptions::new()
                .max_connections(4)
                .acquire_timeout(Duration::from_secs(3))
                .connect(&url)
                .await
            {
                let (uuid, db): (String, String) =
                    sqlx::query_as("SELECT CAST(@@server_uuid AS CHAR), DATABASE()")
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                assert_eq!(db, name);
                return Self {
                    server,
                    name: db,
                    uuid,
                    url,
                    pool,
                };
            }
            assert!(Instant::now() < deadline, "MySQL did not start");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub(super) fn dump(&self) -> Vec<u8> {
        let output = self
            .server
            .mysql_tool("mysqldump")
            .args([
                "--single-transaction",
                "--no-tablespaces",
                "--set-gtid-purged=OFF",
                "--no-create-info",
                "--skip-add-locks",
                "--skip-disable-keys",
                "--skip-triggers",
                "--hex-blob",
                &self.name,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success() && !output.stdout.is_empty(),
            "source snapshot failed"
        );
        output.stdout
    }

    // DML only. All source tables are InnoDB and become visible together.
    pub(super) fn restore(&self, dump: &[u8]) {
        assert_eq!(self.name, "astral_rehearsal_cluster");
        let mut sql = b"SET FOREIGN_KEY_CHECKS=0; START TRANSACTION;\n".to_vec();
        for line in FRESH_SCHEMA
            .lines()
            .filter_map(|l| l.strip_prefix("CREATE TABLE "))
        {
            let table = line.split_whitespace().next().unwrap();
            assert!(
                (table.starts_with("unified_auth_") || table.starts_with("memory_"))
                    && table
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c == b'_' || c.is_ascii_digit())
            );
            writeln!(sql, "DELETE FROM `{table}`;").unwrap();
        }
        sql.extend_from_slice(dump);
        sql.extend_from_slice(b"\nCOMMIT;\n");
        let mut child = self
            .server
            .mysql_tool("mysql")
            .args(["--binary-mode", &self.name])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&sql).unwrap();
        assert!(child.wait().unwrap().success(), "source restore failed");
    }

    fn root_sql(&self, query: &str) -> String {
        let mut cmd = docker();
        cmd.env("MYSQL_PWD", &self.server.root_password).args([
            "exec",
            "-i",
            "-e",
            "MYSQL_PWD",
            &self.server.id,
            "mysql",
            "-uroot",
            "--batch",
            "--skip-column-names",
            "-e",
            query,
            &self.name,
        ]);
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "root query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    pub(super) fn binlog_status(&self) -> (String, u64) {
        let text = self.root_sql("SHOW MASTER STATUS");
        let line = text.lines().next().expect("master status row");
        let mut fields = line.split('\t');
        let file = fields.next().expect("binlog file").to_string();
        let pos: u64 = fields.next().expect("binlog pos").parse().unwrap();

        (file, pos)
    }

    pub(super) fn binlog_events_since(&self, start: &(String, u64)) -> Vec<serde_json::Value> {
        // SHOW BINLOG EVENTS requires a literal log name.
        assert!(start.0.strip_prefix("orderlog.").is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        }));
        let query = format!("SHOW BINLOG EVENTS IN '{}' FROM {}", start.0, start.1);
        let text = self.root_sql(&query);
        let mut events = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() < 6 {
                continue;
            }
            let info = if parts[5].len() > 512 {
                format!("{}...", &parts[5][..512])
            } else {
                parts[5].to_string()
            };
            events.push(serde_json::json!({
                "log_name": parts[0],
                "pos": parts[1].parse::<u64>().ok(),
                "event_type": parts[2],
                "server_id": parts[3].parse::<u64>().ok(),
                "end_log_pos": parts[4].parse::<u64>().ok(),
                "info": info,
            }));
        }
        events
    }
}

pub(in super::super) struct Cluster {
    pub(in super::super) source: Database,
    pub(in super::super) witness: Database,
    pub(in super::super) broker: String,
    pub(in super::super) via_gate: String,
    pub(super) first: Gate,
    pub(in super::super) via_first: String,
    pub(super) gate: Gate,
    _rabbit: Container,
}

impl Cluster {
    pub(super) async fn start() -> Self {
        Self::start_inner(false).await
    }

    pub(super) async fn start_with_binlog() -> Self {
        Self::start_inner(true).await
    }

    async fn start_inner(binlog: bool) -> Self {
        crate::require_remote_host();
        assert_eq!(env::var("RUST_INTEGRATION_REQUIRED").as_deref(), Ok("1"));
        let run = Uuid::new_v4();
        println!(
            "CLUSTER {}",
            json!({"event":"start","run":run.to_string(),"binlog":binlog})
        );
        let source = "astral_rehearsal_cluster";
        let witness = "astral_witness_test_cluster";
        let rabbit = Container::launch(None, run, false);
        let a = Container::launch(Some(source), run, binlog);
        let b = Container::launch(Some(witness), run, binlog);
        let (source, witness) = tokio::join!(Database::open(a, source), Database::open(b, witness));
        assert_ne!(source.uuid, witness.uuid);
        let broker = rabbit.url("amqp", rabbit.addr, "case3a");
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Ok(Ok(conn)) = tokio::time::timeout(
                Duration::from_secs(4),
                Connection::connect(&broker, ConnectionProperties::default()),
            )
            .await
            {
                conn.close(200, "ready".into()).await.unwrap();
                break;
            }
            assert!(Instant::now() < deadline, "RabbitMQ did not start");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let first = Gate::new(rabbit.addr).await;
        let via_first = rabbit.url("amqp", first.addr, "case3a");
        let gate = Gate::new(rabbit.addr).await;
        let via_gate = rabbit.url("amqp", gate.addr, "case3a");
        Self {
            first,
            via_first,
            source,
            witness,
            broker,
            via_gate,
            gate,
            _rabbit: rabbit,
        }
    }
}
