//! `formwork-ssh serve` driven with the real OpenSSH clients (FEP-7): each test starts its own
//! server as the current user on a free port, with a throwaway state directory and client key.
//! It needs OpenSSH (`sshd`, `sftp-server`, `ssh`, `sftp`, `ssh-keygen`), a non-root user, and the
//! `formwork` binary built beside this test (`cargo test --workspace` builds it).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const SSHD: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/local/sbin/sshd",
    "/opt/homebrew/sbin/sshd",
];
const TIMEOUT: Duration = Duration::from_secs(60);

/// A test that cannot exercise its mechanism on this host says so; on a CI runner, where
/// `FW_REQUIRE_EXERCISED=1`, that is a failure rather than a skip.
fn not_exercised(reason: &str) {
    if std::env::var("FW_REQUIRE_EXERCISED").as_deref() == Ok("1") {
        panic!("not exercised on a CI runner: {reason}");
    }
    eprintln!("skipping: {reason}");
}

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
        .unwrap_or(false)
}

/// The `formwork` binary of this build: it sits beside this test's `deps` directory.
/// `formwork`, built in the same profile directory as `formwork-ssh`. The test binary itself sits
/// in `deps/` below that directory, or several levels further down where Cargo keeps a separate
/// build-directory layout, so the search walks up from both and stops at the target directory.
fn formwork_bin() -> Option<PathBuf> {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent()?;
    let starts = [
        Some(PathBuf::from(env!("CARGO_BIN_EXE_formwork-ssh"))),
        std::env::current_exe().ok(),
    ];
    starts.into_iter().flatten().find_map(|start| {
        start
            .ancestors()
            .skip(1)
            .take_while(|dir| dir.starts_with(target))
            .map(|dir| dir.join("formwork"))
            .find(|bin| bin.is_file())
    })
}

fn user() -> String {
    // SAFETY: getpwuid returns static storage, copied out at once.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        assert!(!pw.is_null(), "this user has no passwd entry");
        std::ffi::CStr::from_ptr((*pw).pw_name)
            .to_string_lossy()
            .into_owned()
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Server {
    child: Option<Child>,
    port: u16,
    dir: PathBuf,
    state: PathBuf,
    project: PathBuf,
    key: PathBuf,
    log: Arc<Mutex<String>>,
}

impl Server {
    /// `None` when this host cannot run the server; the reason has been reported.
    fn start() -> Option<Server> {
        Server::start_with(&[])
    }

    /// As `start`, with `rules` added to the blueprint's.
    fn start_with(rules: &[String]) -> Option<Server> {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            not_exercised("sshd run as root behaves differently from the user's own sshd");
            return None;
        }
        let missing: Vec<&str> = ["ssh", "sftp", "ssh-keygen"]
            .into_iter()
            .filter(|t| !on_path(t))
            .collect();
        if !missing.is_empty() {
            not_exercised(&format!("OpenSSH clients missing: {missing:?}"));
            return None;
        }
        if !SSHD.iter().any(|p| Path::new(p).is_file()) && !on_path("sshd") {
            not_exercised("sshd is not installed");
            return None;
        }
        let Some(formwork) = formwork_bin() else {
            not_exercised("the formwork binary is not built; run cargo build -p formwork-cli");
            return None;
        };

        static N: AtomicUsize = AtomicUsize::new(0);
        // Under the target directory, not /tmp: sshd's StrictModes refuses keys below a
        // world-writable directory.
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "formwork-ssh-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        let project = dir.join("project");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        for d in [&dir, &state] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = dir.join("client_key");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success(), "ssh-keygen failed");
        std::fs::copy(key.with_extension("pub"), state.join("authorized_keys")).unwrap();
        let blueprint = dir.join("blueprint.toml");
        let rules: String = rules.iter().map(|r| format!(", \"{r}\"")).collect();
        std::fs::write(
            &blueprint,
            format!("extends = [\"builtin:default\"]\nrules = [\"readwrite:$CWD/**\"{rules}]\n"),
        )
        .unwrap();

        let port = free_port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_formwork-ssh"))
            .arg("serve")
            .args(["--port", &port.to_string()])
            .arg("--state")
            .arg(&state)
            .arg("--workdir")
            .arg(&project)
            .arg("--formwork")
            .arg(&formwork)
            .arg("--")
            .arg("--blueprint")
            .arg(&blueprint)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting formwork-ssh serve");
        let log = Arc::new(Mutex::new(String::new()));
        let (ready_tx, ready_rx) = mpsc::channel();
        {
            let log = log.clone();
            let stderr = child.stderr.take().unwrap();
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if line.contains("listening on") {
                        let _ = ready_tx.send(());
                    }
                    let mut log = log.lock().unwrap();
                    log.push_str(&line);
                    log.push('\n');
                }
            });
        }
        let mut server = Server {
            child: None,
            port,
            dir,
            state,
            project,
            key,
            log,
        };
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if ready_rx.recv_timeout(Duration::from_millis(200)).is_ok() {
                break;
            }
            if let Some(status) = child.try_wait().unwrap() {
                std::thread::sleep(Duration::from_millis(200));
                panic!(
                    "serve exited ({status}) before listening:\n{}",
                    server.log()
                );
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("serve did not listen within {TIMEOUT:?}:\n{}", server.log());
            }
        }
        server.child = Some(child);
        Some(server)
    }

    fn log(&self) -> String {
        self.log.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn ssh_args(&self) -> Vec<String> {
        let mut args = vec!["-F".to_string(), "/dev/null".to_string()];
        for opt in [
            "IdentitiesOnly=yes",
            "BatchMode=yes",
            "LogLevel=ERROR",
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "ConnectTimeout=20",
        ] {
            args.push("-o".into());
            args.push(opt.into());
        }
        args.push("-i".into());
        args.push(self.key.display().to_string());
        args
    }

    fn destination(&self) -> String {
        format!("{}@127.0.0.1", user())
    }

    fn ssh(&self, command: &str, stdin: &[u8]) -> Output {
        let mut cmd = Command::new("ssh");
        cmd.args(self.ssh_args())
            .args(["-p", &self.port.to_string()])
            .arg(self.destination())
            .arg(command);
        run_bounded(cmd, stdin)
    }

    fn sftp(&self, batch: &str) -> Output {
        let mut cmd = Command::new("sftp");
        cmd.args(self.ssh_args())
            .args(["-P", &self.port.to_string(), "-b", "-"])
            .arg(self.destination());
        run_bounded(cmd, batch.as_bytes())
    }

    /// Stops `serve` the hard way: no chance to clean up.
    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // SAFETY: signalling the child this test started.
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            let _ = child.wait();
        }
        // A failing test shows the server's side: sshd's lines and why the executor ended a
        // session are only in serve's stderr.
        if std::thread::panicking() {
            eprintln!("serve's log:\n{}", self.log());
        }
        // An sshd left by a killed `serve` (macOS has no parent-death signal).
        let config = self.state.join("sshd_config");
        let _ = Command::new("pkill")
            .arg("-f")
            .arg(config.as_os_str())
            .status();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run_bounded(mut cmd: Command, stdin: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning an OpenSSH client");
    let mut input = child.stdin.take().unwrap();
    let stdin = stdin.to_vec();
    std::thread::spawn(move || {
        let _ = input.write_all(&stdin);
    });
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = stdout.read_to_end(&mut v);
        v
    });
    let err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = stderr.read_to_end(&mut v);
        v
    });
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{cmd:?} did not finish within {TIMEOUT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Output {
        status,
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_string()
}

/// `$HOME` as the server's user sees it: what sshd starts sessions in.
fn home() -> String {
    std::env::var("HOME").unwrap()
}

/// FW-E2E-107: commands, stdio, status and sftp pass through unchanged, and writes outside the
/// project are refused (FW-ISO19).
#[test]
fn fw_e2e_107_sessions_run_and_are_confined() {
    let Some(server) = Server::start() else {
        return;
    };
    let project = server.project.display().to_string();
    let outside = server.dir.join("outside");

    let out = server.ssh("echo hello", b"");
    assert_eq!(text(&out.stdout), "hello", "{}", server.log());
    let out = server.ssh("exit 7", b"");
    assert_eq!(out.status.code(), Some(7), "the exit status returns");
    let out = server.ssh("tr a-z A-Z", b"abc");
    assert_eq!(text(&out.stdout), "ABC", "stdin reaches the command");
    let out = server.ssh("echo err >&2", b"");
    assert_eq!(text(&out.stderr), "err", "stderr returns separately");
    let out = server.ssh("pwd", b"");
    assert_eq!(
        text(&out.stdout),
        home(),
        "a session starts in the home directory"
    );

    let out = server.ssh(
        &format!("echo written > '{project}/f' && cat '{project}/f'"),
        b"",
    );
    assert_eq!(text(&out.stdout), "written", "the project is writable");
    let out = server.ssh(&format!("echo x > '{}'", outside.display()), b"");
    assert!(
        !out.status.success() && !outside.exists(),
        "a write outside the grant is refused"
    );

    let upload = server.dir.join("upload");
    std::fs::write(&upload, "sftp").unwrap();
    let down = server.dir.join("down");
    let out = server.sftp(&format!(
        "put {} {project}/up\nget {project}/up {}\n",
        upload.display(),
        down.display()
    ));
    assert!(out.status.success(), "sftp: {}", text(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(&down).unwrap(),
        "sftp",
        "sftp round-trips a file"
    );
    let out = server.sftp(&format!("put {} {}\n", upload.display(), outside.display()));
    assert!(
        !out.status.success() && !outside.exists(),
        "sftp writes are confined too"
    );
}

/// FW-E2E-108: a session can neither read the host key nor add a key (FW-ISO22).
#[test]
fn fw_e2e_108_server_state_is_withheld() {
    let Some(server) = Server::start() else {
        return;
    };
    let host_key = server.state.join("ssh_host_ed25519_key");
    let authorized = server.state.join("authorized_keys");
    let before = std::fs::read(&authorized).unwrap();
    let out = server.ssh(&format!("cat '{}'", host_key.display()), b"");
    assert!(
        !out.status.success() && !text(&out.stdout).contains("PRIVATE KEY"),
        "the host key is readable from a session"
    );
    let out = server.ssh(&format!("echo planted >> '{}'", authorized.display()), b"");
    assert!(
        !out.status.success(),
        "authorized_keys is writable from a session"
    );
    assert_eq!(std::fs::read(&authorized).unwrap(), before);
}

/// FW-E2E-109: a local forward carries nothing (FW-ISO21).
#[test]
fn fw_e2e_109_forwarding_is_closed() {
    let Some(server) = Server::start() else {
        return;
    };
    let local = free_port();
    // Forward to the server's own port: an open forward would answer with sshd's banner.
    let mut forward = Command::new("ssh")
        .args(server.ssh_args())
        .args(["-p", &server.port.to_string(), "-N", "-L"])
        .arg(format!("{local}:127.0.0.1:{}", server.port))
        .arg(server.destination())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let conn = loop {
        if let Ok(c) = std::net::TcpStream::connect(("127.0.0.1", local)) {
            break c;
        }
        assert!(
            Instant::now() < deadline,
            "the client never opened its forward listener"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 16];
    let got = (&conn).read(&mut buf).unwrap_or(0);
    let _ = forward.kill();
    let _ = forward.wait();
    assert_eq!(
        got,
        0,
        "a forwarded connection carried data: {:?}",
        &buf[..got]
    );
    assert!(
        server.log().contains("refused local port forward"),
        "sshd did not record the refusal:\n{}",
        server.log()
    );
}

/// An `ssh -tt` client on a pty this test holds the other end of.
struct Terminal {
    child: Child,
    master: std::fs::File,
    output: Arc<Mutex<Vec<u8>>>,
}

impl Terminal {
    fn open(server: &Server) -> Terminal {
        let (mut master, mut slave) = (-1, -1);
        // null_mut for each optional argument: macOS declares them mutable, Linux const.
        let (name, term, size) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // SAFETY: openpty writes two descriptors; the optional arguments are null.
        let rc = unsafe { libc::openpty(&mut master, &mut slave, name, term, size) };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: fresh descriptors, owned from here on.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let mut cmd = Command::new("ssh");
        cmd.arg("-tt")
            .args(server.ssh_args())
            .args(["-p", &server.port.to_string()])
            .arg(server.destination())
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        // SAFETY: setsid between fork and exec, so no terminal signal of the test reaches it.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let master = std::fs::File::from(master);
        let output = Arc::new(Mutex::new(Vec::new()));
        {
            let output = output.clone();
            let mut reader = master.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    output.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
        }
        Terminal {
            child,
            master,
            output,
        }
    }

    fn output(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    fn wait_for(&self, needle: &str) -> bool {
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if self.output().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn type_line(&mut self, line: &str) {
        self.master.write_all(line.as_bytes()).unwrap();
        self.master.write_all(b"\r").unwrap();
    }
}

fn process_running(pattern: &str) -> bool {
    Command::new("pgrep")
        .args(["-f", pattern])
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// FW-E2E-110: a terminal session has a terminal, returns its status, and dies with its client.
#[test]
fn fw_e2e_110_terminal_sessions() {
    let Some(server) = Server::start() else {
        return;
    };
    if server.log().contains("will refuse terminal sessions") {
        not_exercised("sshd cannot take a terminal on this host (devpts is not gid=5)");
        return;
    }
    let mut term = Terminal::open(&server);
    term.type_line("[ -t 0 ] && echo TTY-$((6*7))");
    assert!(term.wait_for("TTY-42"), "no terminal:\n{}", term.output());
    term.type_line("exit 5");
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(s) = term.child.try_wait().unwrap() {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "the terminal session did not end"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(5), "the exit status returns");

    // A client that vanishes hangs its session up.
    let marker = format!("{}", 3_000_000 + std::process::id() % 1_000_000);
    let mut term = Terminal::open(&server);
    term.type_line(&format!("echo READY; sleep {marker}"));
    assert!(term.wait_for("READY"), "no shell:\n{}", term.output());
    std::thread::sleep(Duration::from_millis(500));
    assert!(process_running(&format!("sleep {marker}")));
    term.child.kill().unwrap();
    let _ = term.child.wait();
    let deadline = Instant::now() + Duration::from_secs(10);
    while process_running(&format!("sleep {marker}")) {
        assert!(Instant::now() < deadline, "the session outlived its client");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// FW-E2E-111: a process left running keeps its egress and its confinement (FW-ISO20).
#[test]
fn fw_e2e_111_one_sandbox_outlives_its_command() {
    if !on_path("curl") {
        not_exercised("curl is not installed");
        return;
    }
    let upstream = http_fixture();
    let Some(server) = Server::start_with(&[format!("allow:127.0.0.1:{upstream}")]) else {
        return;
    };
    let survived = server.project.join("detached");
    let outside = server.dir.join("outside-later");
    // After its command has returned, the detached process still writes where the sandbox
    // allows, still reaches the Gateway (a few tries: the session's network comes from the
    // sandbox, not from the ssh session that started it), and still cannot write elsewhere.
    let out = server.ssh(
        &format!(
            "nohup sh -c \"sleep 2; \
             for i in 1 2 3 4 5; do curl -sS -m 5 http://127.0.0.1:{upstream}/ && break; sleep 1; done > '{survived}.tmp' 2>&1; \
             mv '{survived}.tmp' '{survived}'; echo x > '{outside}'\" >/dev/null 2>&1 </dev/null &",
            survived = survived.display(),
            outside = outside.display()
        ),
        b"",
    );
    assert!(out.status.success());
    let deadline = Instant::now() + Duration::from_secs(40);
    while !survived.exists() {
        assert!(
            Instant::now() < deadline,
            "the detached process did not run on"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let fetched = std::fs::read_to_string(&survived).unwrap();
    assert_eq!(
        fetched, "upstream-ok\n",
        "the detached process lost its egress"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(!outside.exists(), "the detached process left the sandbox");
}

/// A loopback HTTP server answering every request with `upstream-ok`; its port.
fn http_fixture() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nupstream-ok\n",
                );
            });
        }
    });
    port
}

/// FW-E2E-112: with `serve` killed, a login runs nothing (FW-ISO23).
#[test]
fn fw_e2e_112_no_session_without_the_sandbox() {
    let Some(mut server) = Server::start() else {
        return;
    };
    let marker = server.project.join("ran");
    server.kill();
    std::thread::sleep(Duration::from_secs(1));
    let out = server.ssh(&format!("touch '{}'", marker.display()), b"");
    assert!(
        !out.status.success(),
        "a session started without its sandbox"
    );
    assert!(!marker.exists(), "a command ran without its sandbox");
}
