//! Runs inside `formwork run` for the life of the server and starts every session's program, so
//! all sessions share one sandbox and one Gateway, and a program a session leaves running keeps
//! its egress after the SSH connection ends (FW-ISO19, FW-ISO20).

use std::collections::BTreeSet;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::wire::{self, Control, Launch, Reply};

/// What a session may set in its program's environment. Everything else comes from the
/// executor's own environment, which Formwork built from the blueprint's env posture.
fn session_var_allowed(name: &str) -> bool {
    matches!(
        name,
        "TERM" | "COLORTERM" | "LANG" | "LANGUAGE" | "SSH_CONNECTION" | "SSH_CLIENT"
    ) || name.starts_with("LC_")
}

/// Session programs whose status a session thread waits for; the orphan reaper leaves them be.
static SESSIONS: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

pub fn run(handoff_fd: RawFd) -> ! {
    #[cfg(target_os = "linux")]
    reap_orphans();
    set_cloexec(handoff_fd);
    // SAFETY: `serve` handed this descriptor to this process for exactly this use.
    let handoff = unsafe { UnixStream::from_raw_fd(handoff_fd) };
    if let Err(e) = wire::send(&handoff, &(), &[]) {
        eprintln!("formwork-ssh executor: reporting ready: {e}");
        std::process::exit(1);
    }
    eprintln!("formwork-ssh executor: accepting sessions");
    loop {
        match wire::recv::<()>(&handoff) {
            Ok(Some(((), fds))) => {
                for fd in fds {
                    std::thread::spawn(move || {
                        if let Err(e) = session(UnixStream::from(fd)) {
                            eprintln!("formwork-ssh executor: session ended: {e}");
                        }
                    });
                }
            }
            // `serve` is gone; so is the sandbox.
            Ok(None) => std::process::exit(0),
            Err(e) => {
                eprintln!("formwork-ssh executor: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn session(conn: UnixStream) -> std::io::Result<()> {
    let Some((launch, fds)) = wire::recv::<Launch>(&conn)? else {
        return Ok(());
    };
    let writer = Arc::new(Mutex::new(conn.try_clone()?));
    let reply = |r: &Reply| wire::send(&writer.lock().unwrap(), r, &[]);
    let mut child = match spawn(launch, fds) {
        Ok(child) => child,
        Err(e) => {
            return reply(&Reply::Failed {
                error: e.to_string(),
            })
        }
    };
    let pid = child.id() as i32;
    reply(&Reply::Started { pid })?;
    let waiter = {
        let writer = writer.clone();
        std::thread::spawn(move || {
            let status = child.wait();
            SESSIONS.lock().unwrap().remove(&pid);
            let r = match status {
                Ok(s) => Reply::Exited {
                    code: s.code(),
                    signal: s.signal(),
                },
                Err(e) => Reply::Failed {
                    error: e.to_string(),
                },
            };
            let _ = wire::send(&writer.lock().unwrap(), &r, &[]);
        })
    };
    // A dropped connection does not end the program, as with OpenSSH: a terminal session gets
    // SIGHUP from its terminal, and anything else runs on until it exits.
    while let Some((Control::Signal(sig), _)) = wire::recv::<Control>(&conn)? {
        // SAFETY: signalling the session's own process group; setsid made the child its leader.
        unsafe { libc::kill(-pid, sig) };
    }
    drop(waiter);
    Ok(())
}

fn spawn(launch: Launch, fds: Vec<OwnedFd>) -> std::io::Result<std::process::Child> {
    let [stdin, stdout, stderr]: [OwnedFd; 3] = fds.try_into().map_err(|f: Vec<OwnedFd>| {
        std::io::Error::other(format!("expected 3 descriptors, got {}", f.len()))
    })?;
    let program = launch
        .argv
        .first()
        .ok_or_else(|| std::io::Error::other("empty argv"))?;
    let mut cmd = Command::new(program);
    cmd.args(&launch.argv[1..]);
    if let Some(arg0) = &launch.arg0 {
        cmd.arg0(arg0);
    }
    cmd.envs(
        launch
            .env
            .iter()
            .filter(|(k, _)| session_var_allowed(k))
            .map(|(k, v)| (k, v)),
    );
    let home = std::env::var_os("HOME");
    match launch
        .cwd
        .as_deref()
        .filter(|d| std::path::Path::new(d).is_dir())
    {
        Some(dir) => {
            cmd.current_dir(dir);
        }
        None => {
            if let Some(home) = home {
                cmd.current_dir(home);
            }
        }
    }
    cmd.stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let tty = launch.tty;
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if tty && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // Held across spawn, so the reaper never takes a session's status before it is registered.
    let mut sessions = SESSIONS.lock().unwrap();
    let child = cmd.spawn()?;
    sessions.insert(child.id() as i32);
    Ok(child)
}

/// `formwork run` is a child subreaper on Linux (so double-forked processes stay in the session)
/// but waits only for this executor; becoming the nearest subreaper and reaping what is adopted
/// keeps processes that sessions leave behind from lingering as zombies for the server's life.
#[cfg(target_os = "linux")]
fn reap_orphans() {
    use std::time::Duration;
    // SAFETY: PR_SET_CHILD_SUBREAPER takes a scalar flag and affects only this process.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    std::thread::spawn(|| loop {
        // SAFETY: waitid fills the zeroed siginfo; WNOWAIT leaves the child waitable.
        let pid = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let flags = libc::WEXITED | libc::WNOWAIT;
            if libc::waitid(libc::P_ALL, 0, &mut info, flags) != 0 {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            info.si_pid()
        };
        let sessions = SESSIONS.lock().unwrap();
        if pid <= 0 || sessions.contains(&pid) {
            drop(sessions);
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        // SAFETY: reaping a child this process adopted and nobody else waits for.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    });
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: fcntl on a descriptor this process owns.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
}
