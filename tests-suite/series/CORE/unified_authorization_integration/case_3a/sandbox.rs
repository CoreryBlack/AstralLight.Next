//! Run inside an SSH session on the designated Linux test host. Each MySQL
//! lives in a separate networkless container with a volatile data directory.
use astral_db::UnifiedDatabaseAuthority;
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions},
    MySqlPool,
};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) struct Server {
    directory: PathBuf,
    name: String,
    container: Option<String>,
    child: Option<Child>,
}

pub(super) fn pool(socket: &Path) -> MySqlPool {
    MySqlPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy_with(options(socket).database("case3a"))
}

fn options(socket: &Path) -> MySqlConnectOptions {
    MySqlConnectOptions::new().username("root").socket(socket)
}

fn docker() -> Command {
    let mut command = Command::new("docker");
    command
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST")
        .args(["--host", "unix:///var/run/docker.sock"]);
    command
}

use crate::require_remote_host;

// Bound initialization and local dump/restore even on a wedged client.
fn run(command: &mut Command) {
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "MySQL utility failed: {status}");
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("MySQL utility timeout");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

impl Server {
    pub(super) async fn new(schema: &str) -> (Self, UnifiedDatabaseAuthority) {
        require_remote_host();
        let name = format!("al3a-{}", Uuid::new_v4().simple());
        let directory = Path::new("/tmp").join(&name);
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let mut server = Self {
            directory,
            name,
            container: None,
            child: None,
        };
        // The 0700 parent remains private to the SSH user. Only its socket
        // subdirectory is exposed to the unprivileged MySQL image user.
        let sockets = server.directory.join("sockets");
        fs::create_dir(&sockets).unwrap();
        fs::set_permissions(&sockets, fs::Permissions::from_mode(0o777)).unwrap();
        let created = docker()
            .args([
                "run",
                "--pull=never",
                "--detach",
                "--rm",
                "--name",
                &server.name,
                "--network=none",
                "--read-only",
                "--user=mysql",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--cpus=1",
                "--memory=768m",
                "--pids-limit=128",
                "--tmpfs",
                "/var/lib/mysql:rw,nosuid,nodev,noexec,size=384m,uid=999,gid=999,mode=0700",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
                "--mount",
                &format!("type=bind,src={},dst=/run/case3a", sockets.display()),
                "--entrypoint",
                "sleep",
                "mysql:8.0",
                "360",
            ])
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "cannot start disposable MySQL container"
        );
        let id = String::from_utf8(created.stdout).unwrap().trim().to_owned();
        assert!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        server.container = Some(id);
        run(server.command("mysqld").arg("--initialize-insecure"));
        server.start().await;
        let admin = MySqlPool::connect_with(options(&server.socket()))
            .await
            .unwrap();
        let (uuid, version, local): (String, String, u64) = sqlx::query_as(
            "SELECT CAST(@@server_uuid AS CHAR), VERSION(), CAST(@@skip_networking AS UNSIGNED)",
        )
        .fetch_one(&admin)
        .await
        .unwrap();
        assert_eq!(local, 1);
        assert!(
            version.starts_with("8.0."),
            "expected MySQL 8.0, got {version}"
        );
        eprintln!("Case 3a isolated MySQL {version} ready, TCP disabled");
        sqlx::query("CREATE DATABASE case3a")
            .execute(&admin)
            .await
            .unwrap();
        admin.close().await;
        let db = pool(&server.socket());
        sqlx::raw_sql(schema).execute(&db).await.unwrap();
        db.close().await;
        (
            server,
            UnifiedDatabaseAuthority::new(uuid.parse().unwrap(), "case3a".into()).unwrap(),
        )
    }

    pub(super) fn socket(&self) -> PathBuf {
        self.directory.join("sockets/db.sock")
    }

    fn command(&self, name: &str) -> Command {
        let mut cmd = docker();
        cmd.arg("exec");
        if name == "mysql" {
            cmd.arg("-i");
        }
        cmd.arg(self.container.as_ref().unwrap())
            .arg(name)
            .args(["--no-defaults", "--socket=/run/case3a/db.sock"]);
        if name == "mysqld" {
            cmd.args([
                "--datadir=/var/lib/mysql",
                "--pid-file=/tmp/case3a.pid",
                "--skip-networking",
                "--mysqlx=OFF",
                "--skip-log-bin",
                "--secure-file-priv=NULL",
                "--innodb-buffer-pool-size=64M",
                "--max-connections=24",
                "--log-error-verbosity=1",
            ]);
        } else {
            cmd.args(["--protocol=SOCKET", "--user=root"]);
        }
        cmd
    }

    pub(super) async fn start(&mut self) {
        assert!(self.child.is_none());
        self.child = Some(self.command("mysqld").spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "mysqld exited"
            );
            if self.socket().exists() {
                if let Ok(db) = MySqlPoolOptions::new()
                    .acquire_timeout(Duration::from_secs(1))
                    .connect_with(options(&self.socket()))
                    .await
                {
                    db.close().await;
                    break;
                }
            }
            assert!(Instant::now() < deadline, "MySQL start timeout");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    pub(super) async fn stop(&mut self) {
        let db = pool(&self.socket());
        sqlx::raw_sql("SHUTDOWN").execute(&db).await.unwrap();
        db.close().await;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                assert!(status.success());
                self.child = None;
                return;
            }
            assert!(Instant::now() < deadline, "MySQL shutdown timeout");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub(super) fn snapshot(&self, name: &str) {
        let dump = fs::File::create_new(self.directory.join(name)).unwrap();
        run(self
            .command("mysqldump")
            .args([
                "--single-transaction",
                "--hex-blob",
                "--no-tablespaces",
                "--set-gtid-purged=OFF",
                "case3a",
            ])
            .stdout(Stdio::from(dump)));
    }
    pub(super) fn restore(&self, name: &str) {
        let dump = fs::File::open(self.directory.join(name)).unwrap();
        run(self.command("mysql").arg("case3a").stdin(Stdio::from(dump)));
    }

    pub(super) fn finish(mut self) {
        assert!(self.child.is_none());
        run(docker()
            .args([
                "rm",
                "--force",
                "--volumes",
                self.container.as_ref().unwrap(),
            ])
            .stdout(Stdio::null()));
        self.container = None;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(id) = self.container.take() {
            let _ = docker()
                .args(["rm", "--force", "--volumes", &id])
                .stdout(Stdio::null())
                .status();
        }
        if let Err(err) = fs::remove_dir_all(&self.directory) {
            eprintln!("case3a cleanup failed {:?}: {err}", self.directory);
        }
    }
}
