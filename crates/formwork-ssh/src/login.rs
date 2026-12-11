//! sshd's `ForceCommand`: runs outside the sandbox, as the logged-in user, and hands the session
//! to the executor inside it. Without a terminal the session's own stdio is passed in; with one,
//! a fresh pty is opened here and relayed, since sshd's terminal is already the controlling
//! terminal of this process's session and cannot become another's.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};

use crate::wire::{self, Control, Launch, Reply};

const FORWARDED: [libc::c_int; 6] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

pub fn run(socket: &Path) -> i32 {
    match login(socket) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("formwork-ssh: {e}");
            255
        }
    }
}

fn login(socket: &Path) -> io::Result<i32> {
    // FW-ISO23: no executor means no sandbox, and then nothing runs.
    let conn = UnixStream::connect(socket).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "the sandbox is not running (no executor at {}): {e}",
                socket.display()
            ),
        )
    })?;
    let shell = login_shell();
    let (argv, arg0) = match std::env::var("SSH_ORIGINAL_COMMAND") {
        Ok(command) => (vec![shell, "-c".to_string(), command], None),
        // Never fall back to an interactive shell for a command that was sent.
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(io::Error::other("the command is not valid UTF-8"))
        }
        Err(std::env::VarError::NotPresent) => {
            let name = Path::new(&shell)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            (
                vec![shell.clone()],
                Some(format!("-{}", name.unwrap_or(shell))),
            )
        }
    };
    let tty = isatty(0);
    let launch = Launch {
        argv,
        arg0,
        env: std::env::vars().collect(),
        cwd: std::env::current_dir()
            .ok()
            .map(|d| d.to_string_lossy().into_owned()),
        tty,
    };
    let signals = SignalPipe::install()?;
    if tty {
        relay_terminal(&conn, launch, &signals)
    } else {
        wire::send(&conn, &launch, &[0, 1, 2])?;
        // The program holds the session's stdin and stdout now; sshd sees their end of file when
        // it closes them, not when this process exits.
        redirect_to_null(&[0, 1]);
        wait_plain(&conn, &signals)
    }
}

fn login_shell() -> String {
    if let Ok(shell) = std::env::var("SHELL") {
        if !shell.is_empty() {
            return shell;
        }
    }
    // SAFETY: getpwuid returns a pointer into static storage, read before any other call.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_shell.is_null() {
            let shell = std::ffi::CStr::from_ptr((*pw).pw_shell)
                .to_string_lossy()
                .into_owned();
            if !shell.is_empty() {
                return shell;
            }
        }
    }
    "/bin/sh".to_string()
}

fn wait_plain(conn: &UnixStream, signals: &SignalPipe) -> io::Result<i32> {
    expect_started(conn)?;
    let mut fds = [
        pollfd(conn.as_raw_fd(), libc::POLLIN),
        pollfd(signals.read_fd(), libc::POLLIN),
    ];
    loop {
        poll(&mut fds, -1)?;
        if fds[1].revents & libc::POLLIN != 0 {
            for sig in signals.drain() {
                wire::send(conn, &Control::Signal(sig), &[])?;
            }
        }
        if fds[0].revents != 0 {
            return exit_reply(conn);
        }
    }
}

fn relay_terminal(conn: &UnixStream, launch: Launch, signals: &SignalPipe) -> io::Result<i32> {
    let (master, slave) = open_pty()?;
    let saved = termios(0)?;
    copy_window_size(0, master.as_raw_fd());
    let s = slave.as_raw_fd();
    wire::send(conn, &launch, &[s, s, s])?;
    drop(slave);
    expect_started(conn)?;
    let mut raw = saved;
    // SAFETY: cfmakeraw only edits the struct.
    unsafe { libc::cfmakeraw(&mut raw) };
    set_termios(0, &raw)?;
    let result = pump(conn, master.as_raw_fd(), signals);
    let _ = set_termios(0, &saved);
    result
}

/// Copies between sshd's terminal (fds 0 and 1) and the session's pty until the program exits.
fn pump(conn: &UnixStream, master: RawFd, signals: &SignalPipe) -> io::Result<i32> {
    set_nonblocking(master);
    let mut to_master: Vec<u8> = Vec::new();
    let mut to_out: Vec<u8> = Vec::new();
    let mut master_open = true;
    let mut exit: Option<i32> = None;
    let mut buf = [0u8; 16384];
    loop {
        let mut fds = [
            pollfd(
                0,
                if to_master.len() < 65536 {
                    libc::POLLIN
                } else {
                    0
                },
            ),
            pollfd(if master_open { master } else { -1 }, {
                let mut ev = 0;
                if to_out.len() < 65536 {
                    ev |= libc::POLLIN;
                }
                if !to_master.is_empty() {
                    ev |= libc::POLLOUT;
                }
                ev
            }),
            pollfd(1, if to_out.is_empty() { 0 } else { libc::POLLOUT }),
            pollfd(signals.read_fd(), libc::POLLIN),
            pollfd(
                if exit.is_none() { conn.as_raw_fd() } else { -1 },
                libc::POLLIN,
            ),
        ];
        // Once the program has exited, read what it left in the pty, then stop.
        poll(&mut fds, if exit.is_some() { 100 } else { -1 })?;
        let mut progressed = false;
        if fds[3].revents & libc::POLLIN != 0 {
            for sig in signals.drain() {
                match sig {
                    libc::SIGWINCH => copy_window_size(0, master),
                    libc::SIGHUP => {
                        wire::send(conn, &Control::Signal(libc::SIGHUP), &[])?;
                        return Ok(129);
                    }
                    _ => wire::send(conn, &Control::Signal(sig), &[])?,
                }
            }
        }
        if fds[4].revents != 0 {
            exit = Some(exit_reply(conn)?);
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match read(0, &mut buf) {
                Ok(0) | Err(_) => {
                    // sshd closed the terminal: the client is gone, so hang the session up.
                    wire::send(conn, &Control::Signal(libc::SIGHUP), &[])?;
                    return Ok(129);
                }
                Ok(n) => {
                    to_master.extend_from_slice(&buf[..n]);
                    progressed = true;
                }
            }
        }
        if fds[1].revents & libc::POLLOUT != 0 {
            if let Ok(n) = write(master, &to_master) {
                to_master.drain(..n);
            }
        }
        if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match read(master, &mut buf) {
                Ok(n) if n > 0 => {
                    to_out.extend_from_slice(&buf[..n]);
                    progressed = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                // End of file or EIO: every slave descriptor is closed.
                _ => master_open = false,
            }
        }
        if fds[2].revents & libc::POLLOUT != 0 {
            if let Ok(n) = write(1, &to_out) {
                to_out.drain(..n);
            }
        }
        if let Some(code) = exit {
            if !progressed && to_out.is_empty() {
                return Ok(code);
            }
        }
    }
}

fn expect_started(conn: &UnixStream) -> io::Result<()> {
    match wire::recv::<Reply>(conn)? {
        Some((Reply::Started { .. }, _)) => Ok(()),
        Some((Reply::Failed { error }, _)) => Err(io::Error::other(error)),
        Some((other, _)) => Err(io::Error::other(format!("unexpected reply {other:?}"))),
        None => Err(io::Error::other("the executor closed the session")),
    }
}

fn exit_reply(conn: &UnixStream) -> io::Result<i32> {
    match wire::recv::<Reply>(conn)? {
        Some((
            Reply::Exited {
                code: Some(code), ..
            },
            _,
        )) => Ok(code),
        Some((
            Reply::Exited {
                signal: Some(sig), ..
            },
            _,
        )) => Ok(128 + sig),
        Some((Reply::Failed { error }, _)) => Err(io::Error::other(error)),
        Some((other, _)) => Err(io::Error::other(format!("unexpected reply {other:?}"))),
        None => Err(io::Error::other("the executor closed the session")),
    }
}

struct SignalPipe {
    read: OwnedFd,
}

static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(sig: libc::c_int) {
    let fd = SIGNAL_WRITE_FD.load(Ordering::Relaxed);
    let byte = sig as u8;
    // SAFETY: write is async-signal-safe; a full pipe drops the byte, which is acceptable.
    unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
}

impl SignalPipe {
    fn install() -> io::Result<Self> {
        let mut fds = [0; 2];
        // SAFETY: pipe writes two descriptors into the array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            set_nonblocking(fd);
            // SAFETY: fcntl on descriptors this process owns.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        SIGNAL_WRITE_FD.store(fds[1], Ordering::Relaxed);
        for sig in FORWARDED.iter().chain([libc::SIGWINCH].iter()) {
            // SAFETY: installing a handler that only calls write.
            unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = on_signal as *const () as usize;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(*sig, &action, std::ptr::null_mut());
            }
        }
        // SAFETY: fds[0] is a fresh descriptor this struct now owns.
        Ok(Self {
            read: unsafe { OwnedFd::from_raw_fd(fds[0]) },
        })
    }

    fn read_fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    fn drain(&self) -> Vec<libc::c_int> {
        let mut buf = [0u8; 64];
        let mut out = Vec::new();
        while let Ok(n) = read(self.read_fd(), &mut buf) {
            if n == 0 {
                break;
            }
            out.extend(buf[..n].iter().map(|&b| b as libc::c_int));
        }
        out
    }
}

fn open_pty() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty writes two descriptors; the name, termios and winsize arguments are optional.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in [master, slave] {
        // SAFETY: fcntl on descriptors this process owns.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // The session's terminal starts with the client's modes (echo, erase character, ...).
    if let Ok(t) = termios(0) {
        let _ = set_termios(slave, &t);
    }
    // SAFETY: both descriptors are fresh and owned from here on.
    Ok(unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) })
}

fn copy_window_size(from: RawFd, to: RawFd) {
    // SAFETY: TIOCGWINSZ/TIOCSWINSZ read and write a winsize struct.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(from, libc::TIOCGWINSZ, &mut ws) == 0 {
            libc::ioctl(to, libc::TIOCSWINSZ, &ws);
        }
    }
}

fn termios(fd: RawFd) -> io::Result<libc::termios> {
    // SAFETY: tcgetattr fills the struct.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(t)
    }
}

fn set_termios(fd: RawFd, t: &libc::termios) -> io::Result<()> {
    // SAFETY: tcsetattr reads the struct.
    if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn isatty(fd: RawFd) -> bool {
    // SAFETY: isatty only inspects the descriptor.
    unsafe { libc::isatty(fd) == 1 }
}

fn redirect_to_null(fds: &[RawFd]) {
    // SAFETY: opening /dev/null and duplicating it over this process's own stdio.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null < 0 {
            return;
        }
        for &fd in fds {
            libc::dup2(null, fd);
        }
        libc::close(null);
    }
}

fn set_nonblocking(fd: RawFd) {
    // SAFETY: fcntl on a descriptor this process owns.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], timeout_ms: libc::c_int) -> io::Result<usize> {
    loop {
        // SAFETY: fds is a live slice of pollfd.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}
