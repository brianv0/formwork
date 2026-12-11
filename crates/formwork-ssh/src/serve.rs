//! `formwork-ssh serve`: OpenSSH's sshd, run as the logged-in user, whose every session is
//! handed by `login` to one executor confined by `formwork run`.

use std::ffi::OsString;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use crate::wire;

pub struct Options {
    pub listen: String,
    pub port: u16,
    pub state: Option<PathBuf>,
    pub authorized_keys: Option<PathBuf>,
    pub formwork: Option<PathBuf>,
    pub sshd: Option<PathBuf>,
    pub sftp_server: Option<PathBuf>,
    pub workdir: Option<PathBuf>,
    /// Passed to `formwork run` before `--`: the blueprint and any overrides.
    pub formwork_args: Vec<OsString>,
}

const SSHD: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/local/sbin/sshd",
    "/opt/homebrew/sbin/sshd",
];
const SFTP_SERVER: &[&str] = &[
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
    "/usr/lib/ssh/sftp-server",
    "/usr/libexec/sftp-server",
    "/usr/local/libexec/sftp-server",
    "/opt/homebrew/libexec/sftp-server",
];
const SSH_KEYGEN: &[&str] = &[
    "/usr/bin/ssh-keygen",
    "/usr/local/bin/ssh-keygen",
    "/opt/homebrew/bin/ssh-keygen",
];

static STOP: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_stop(sig: libc::c_int) {
    STOP.store(sig, Ordering::Relaxed);
}

pub fn run(opts: Options) -> Result<(), String> {
    let me = current_user()?;
    let home = PathBuf::from(&me.home);
    let state = match &opts.state {
        Some(s) => absolute(s)?,
        None => std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/state"))
            .join("formwork-ssh"),
    };
    std::fs::create_dir_all(&state).map_err(|e| format!("creating {}: {e}", state.display()))?;
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("securing {}: {e}", state.display()))?;
    let authorized_keys = match &opts.authorized_keys {
        Some(p) => absolute(p)?,
        None => state.join("authorized_keys"),
    };
    if !authorized_keys.is_file() {
        return Err(format!(
            "no authorized keys at {0}: put the public key you will connect with there, e.g.\n  \
             cp ~/.ssh/id_ed25519.pub {0}",
            authorized_keys.display()
        ));
    }
    let this = std::env::current_exe().map_err(|e| format!("locating this binary: {e}"))?;
    let formwork = match &opts.formwork {
        Some(p) => absolute(p)?,
        None => on_path("formwork").ok_or("formwork is not on PATH; pass --formwork <path>")?,
    };
    let sshd = find(&opts.sshd, SSHD, "sshd")?;
    let sftp_server = find(&opts.sftp_server, SFTP_SERVER, "sftp-server")?;
    let keygen = find(&None, SSH_KEYGEN, "ssh-keygen")?;
    let workdir = match &opts.workdir {
        Some(d) => absolute(d)?,
        None => std::env::current_dir().map_err(|e| e.to_string())?,
    };
    // sshd_config has no quoting for these, and ForceCommand goes through a shell.
    for p in [&state, &authorized_keys, &this, &sftp_server] {
        let s = p.to_string_lossy();
        if s.contains(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '\\') {
            return Err(format!(
                "{} has whitespace or quotes, which sshd_config cannot carry",
                s
            ));
        }
    }

    let host_key = state.join("ssh_host_ed25519_key");
    if !host_key.exists() {
        let status = Command::new(&keygen)
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "formwork-ssh host key",
                "-f",
            ])
            .arg(&host_key)
            .status()
            .map_err(|e| format!("running {}: {e}", keygen.display()))?;
        if !status.success() {
            return Err("ssh-keygen could not make the host key".into());
        }
    }

    if let Some(warning) = pty_group_warning() {
        eprintln!("formwork-ssh: warning: {warning}");
    }

    let socket = state.join("login.sock");
    let _ = std::fs::remove_file(&socket);
    let listener =
        UnixListener::bind(&socket).map_err(|e| format!("binding {}: {e}", socket.display()))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;

    let config = state.join("sshd_config");
    std::fs::write(
        &config,
        sshd_config(
            &opts,
            &me.name,
            &host_key,
            &authorized_keys,
            &this,
            &socket,
            &sftp_server,
        ),
    )
    .map_err(|e| format!("writing {}: {e}", config.display()))?;

    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(sig, on_stop as *const () as libc::sighandler_t) };
    }

    let (mut executor, handoff) =
        start_executor(&formwork, &opts.formwork_args, &state, &this, &workdir)?;
    std::thread::spawn(move || hand_off(listener, handoff));
    let mut sshd_cmd = Command::new(&sshd);
    sshd_cmd.arg("-D").arg("-e").arg("-f").arg(&config);
    // A killed `serve` takes the sandbox down with it (the executor sees its hand-off socket
    // close); on Linux sshd follows too, instead of holding the port refusing every session.
    #[cfg(target_os = "linux")]
    // SAFETY: prctl with scalar arguments, between fork and exec.
    unsafe {
        sshd_cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut sshd_child = match sshd_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            stop_executor(&mut executor);
            return Err(format!("starting {}: {e}", sshd.display()));
        }
    };
    if let Err(e) = wait_listening(&opts, &mut sshd_child) {
        // SAFETY: signalling the child this process started.
        unsafe { libc::kill(sshd_child.id() as i32, libc::SIGTERM) };
        let _ = sshd_child.wait();
        stop_executor(&mut executor);
        let _ = std::fs::remove_file(&socket);
        return Err(e);
    }
    announce(&keygen, &host_key, &opts, &me.name, &state);

    let outcome = loop {
        if let Some(status) = sshd_child.try_wait().map_err(|e| e.to_string())? {
            break Err(format!("sshd exited ({status}); see its log lines above"));
        }
        if let Some(status) = executor.try_wait().map_err(|e| e.to_string())? {
            break Err(format!(
                "the sandbox exited ({status}); see formwork's log lines above"
            ));
        }
        let sig = STOP.load(Ordering::Relaxed);
        if sig != 0 {
            eprintln!("formwork-ssh: stopping (signal {sig})");
            break Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    // SAFETY: signalling the child this process started.
    unsafe { libc::kill(sshd_child.id() as i32, libc::SIGTERM) };
    let _ = sshd_child.wait();
    stop_executor(&mut executor);
    let _ = std::fs::remove_file(&socket);
    outcome
}

fn start_executor(
    formwork: &Path,
    formwork_args: &[OsString],
    state: &Path,
    this: &Path,
    workdir: &Path,
) -> Result<(Child, UnixStream), String> {
    let (ours, theirs) = UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
    let handoff_fd = theirs.as_raw_fd();
    let mut cmd = Command::new(formwork);
    cmd.arg("run")
        .args(formwork_args)
        // FW-ISO22: the host key, the authorized keys and the login socket stay outside the
        // sandbox, whatever the operator's blueprint grants. `/**` because a bare directory
        // denies only the directory itself: Seatbelt compiles it to a literal, not a subpath.
        .arg("--rule")
        .arg(format!("deny:{}/**", state.display()))
        .arg("--")
        .arg(this)
        .args(["executor", "--handoff-fd", &handoff_fd.to_string()])
        .current_dir(workdir);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            // Its own process group, so stopping the server reaches formwork and the executor.
            libc::setpgid(0, 0);
            let flags = libc::fcntl(handoff_fd, libc::F_GETFD);
            libc::fcntl(handoff_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            Ok(())
        });
    }
    let child = cmd.spawn();
    drop(theirs);
    let mut child = child.map_err(|e| format!("starting {}: {e}", formwork.display()))?;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if Instant::now() > deadline {
            stop_executor(&mut child);
            return Err("the sandbox did not report ready within 60s".into());
        }
        let mut pfd = libc::pollfd {
            fd: ours.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        if unsafe { libc::poll(&mut pfd, 1, 200) } > 0 {
            if let Ok(Some(((), _))) = wire::recv::<()>(&ours) {
                return Ok((child, ours));
            }
            let status = child.wait().map_err(|e| e.to_string())?;
            return Err(format!(
                "the sandbox did not start ({status}); see formwork's log lines above"
            ));
        }
    }
}

/// Accepts each `login` connection out here and hands it to the executor, so nothing inside the
/// sandbox has to accept a connection: it only reads and writes descriptors it was given.
fn hand_off(listener: UnixListener, executor: UnixStream) {
    for conn in listener.incoming() {
        match conn {
            Ok(conn) => {
                if let Err(e) = wire::send(&executor, &(), &[conn.as_raw_fd()]) {
                    eprintln!("formwork-ssh: handing a session to the sandbox: {e}");
                    return;
                }
            }
            Err(e) => eprintln!("formwork-ssh: accept: {e}"),
        }
    }
}

/// Returns once sshd accepts connections, so "listening" is never announced before it is true.
fn wait_listening(opts: &Options, sshd: &mut Child) -> Result<(), String> {
    let host = match opts.listen.as_str() {
        "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        other => other,
    };
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host, opts.port))
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| format!("cannot resolve the listen address {host}"))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = sshd.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("sshd exited ({status}); see its log lines above"));
        }
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("sshd did not listen on {addr} within 30s"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn stop_executor(child: &mut Child) {
    // SAFETY: the group formwork leads (setpgid in start_executor).
    unsafe { libc::kill(-(child.id() as i32), libc::SIGTERM) };
    let _ = child.wait();
}

#[allow(clippy::too_many_arguments)]
fn sshd_config(
    opts: &Options,
    user: &str,
    host_key: &Path,
    authorized_keys: &Path,
    this: &Path,
    socket: &Path,
    sftp_server: &Path,
) -> String {
    format!(
        "# Written by formwork-ssh serve at every start; edits are lost.\n\
         Port {port}\n\
         ListenAddress {listen}\n\
         HostKey {host_key}\n\
         PidFile none\n\
         UsePAM no\n\
         AllowUsers {user}\n\
         AuthenticationMethods publickey\n\
         PubkeyAuthentication yes\n\
         PasswordAuthentication no\n\
         AuthorizedKeysFile {authorized_keys}\n\
         # Forwarding would reach the network from sshd, outside the sandbox (FW-ISO21).\n\
         DisableForwarding yes\n\
         PermitTunnel no\n\
         # ~/.ssh/rc and ~/.ssh/environment would run or apply outside the sandbox (FW-ISO21).\n\
         PermitUserRC no\n\
         PermitUserEnvironment no\n\
         AcceptEnv LANG LANGUAGE LC_* COLORTERM\n\
         PrintMotd no\n\
         PrintLastLog no\n\
         MaxSessions 64\n\
         ClientAliveInterval 30\n\
         ForceCommand exec {this} login --socket {socket}\n\
         Subsystem sftp {sftp_server}\n",
        port = opts.port,
        listen = opts.listen,
        host_key = host_key.display(),
        authorized_keys = authorized_keys.display(),
        this = this.display(),
        socket = socket.display(),
        sftp_server = sftp_server.display(),
    )
}

fn announce(keygen: &Path, host_key: &Path, opts: &Options, user: &str, state: &Path) {
    let fingerprint = Command::new(keygen)
        .arg("-lf")
        .arg(host_key.with_extension("pub"))
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let host = if opts.listen == "0.0.0.0" || opts.listen == "::" {
        "<this host>"
    } else {
        &opts.listen
    };
    eprintln!(
        "\nformwork-ssh: listening on {listen}:{port}; every session runs inside the sandbox.\n\
         host key: {fingerprint}\n\
         state: {state}\n\n\
         Connect with:  ssh -p {port} {user}@{host}\n\
         or add to ~/.ssh/config on the client (Claude Desktop reads it):\n\n\
         Host formwork-sandbox\n  HostName {host}\n  Port {port}\n  User {user}\n",
        listen = opts.listen,
        port = opts.port,
        state = state.display(),
    );
}

/// sshd, not running as root, can only take a terminal it can give the `tty` group: one the
/// kernel already made group `tty` (devpts `gid=5`, and macOS), or any when this user is in `tty`.
fn pty_group_warning() -> Option<String> {
    // SAFETY: getgrnam returns static storage, read at once; openpty writes two descriptors;
    // fstat fills the struct; getgroups writes at most the array's length.
    unsafe {
        let group = libc::getgrnam(c"tty".as_ptr());
        if group.is_null() {
            return None;
        }
        let tty_gid = (*group).gr_gid;
        let mut groups = [0 as libc::gid_t; 256];
        let n = libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr());
        if libc::getegid() == tty_gid || groups[..n.max(0) as usize].contains(&tty_gid) {
            return None;
        }
        let (mut master, mut slave) = (-1, -1);
        // null_mut for every optional argument: macOS declares them mutable, Linux const.
        let (name, term, size) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if libc::openpty(&mut master, &mut slave, name, term, size) != 0 {
            return None;
        }
        let mut st: libc::stat = std::mem::zeroed();
        let ok = libc::fstat(slave, &mut st) == 0;
        libc::close(master);
        libc::close(slave);
        (ok && st.st_gid != tty_gid).then(|| {
            "new terminals here are not group tty (devpts is mounted without gid=5), so sshd, \
             running as you, will refuse terminal sessions; commands and sftp still work. Fix: \
             mount devpts with gid=5,mode=620, or add this user to the tty group"
                .to_string()
        })
    }
}

struct User {
    name: String,
    home: String,
}

fn current_user() -> Result<User, String> {
    // SAFETY: getpwuid returns static storage, copied out before any other call.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            return Err("this user has no passwd entry".into());
        }
        let s = |p: *const libc::c_char| std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
        Ok(User {
            name: s((*pw).pw_name),
            home: s((*pw).pw_dir),
        })
    }
}

fn find(given: &Option<PathBuf>, candidates: &[&str], name: &str) -> Result<PathBuf, String> {
    if let Some(p) = given {
        return absolute(p);
    }
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .or_else(|| on_path(name))
        .ok_or_else(|| format!("{name} not found in the usual places or on PATH; install OpenSSH"))
}

fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))
}
