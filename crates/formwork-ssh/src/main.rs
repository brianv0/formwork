//! OpenSSH, run as the logged-in user, with every session inside one long-lived Formwork sandbox.
//! See README.md.

mod executor;
mod login;
mod serve;
mod wire;

use std::ffi::OsString;
use std::path::PathBuf;

const USAGE: &str = "\
usage:
  formwork-ssh serve [options] [-- <formwork run options>]
      Start sshd as you, on a port of its own, with every session confined by
      `formwork run <formwork run options>`. Example:
        formwork-ssh serve -- --blueprint examples/blueprints/claude-code-ssh.toml

options:
  --listen <addr>            address to listen on (default 127.0.0.1)
  --port <n>                 port (default 2222)
  --state <dir>              host key, sshd_config, socket (default ~/.local/state/formwork-ssh)
  --authorized-keys <file>   keys allowed to log in (default <state>/authorized_keys)
  --workdir <dir>            where formwork runs, i.e. what $CWD means in the blueprint
                             (default: the current directory)
  --formwork <path>          the formwork binary (default: formwork on PATH)
  --sshd <path>              the sshd binary (default: found in the usual places)
  --sftp-server <path>       the sftp-server binary (default: found in the usual places)

Internal, used by `serve`:
  formwork-ssh login --socket <path>                 sshd's ForceCommand
  formwork-ssh executor --handoff-fd <n>              the process inside the sandbox";

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else { usage_exit() };
    let rest: Vec<OsString> = args.collect();
    match cmd.to_str() {
        Some("serve") => {
            let opts = serve_options(rest).unwrap_or_else(|e| fail(&e));
            if let Err(e) = serve::run(opts) {
                fail(&e);
            }
        }
        Some("login") => {
            let mut socket = None;
            let mut it = rest.into_iter();
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--socket") => socket = it.next().map(PathBuf::from),
                    _ => usage_exit(),
                }
            }
            let socket = socket.unwrap_or_else(|| usage_exit());
            std::process::exit(login::run(&socket));
        }
        Some("executor") => {
            let fd = match rest.as_slice() {
                [flag, n] if flag == "--handoff-fd" => n.to_str().and_then(|n| n.parse().ok()),
                _ => None,
            };
            executor::run(fd.unwrap_or_else(|| usage_exit()));
        }
        Some("-h" | "--help" | "help") => println!("{USAGE}"),
        _ => usage_exit(),
    }
}

fn serve_options(args: Vec<OsString>) -> Result<serve::Options, String> {
    let mut opts = serve::Options {
        listen: "127.0.0.1".into(),
        port: 2222,
        state: None,
        authorized_keys: None,
        formwork: None,
        sshd: None,
        sftp_server: None,
        workdir: None,
        formwork_args: Vec::new(),
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let flag = a.to_str().ok_or("arguments must be UTF-8")?.to_string();
        if flag == "--" {
            opts.formwork_args = it.collect();
            break;
        }
        let mut value = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => opts.listen = value()?.to_string_lossy().into_owned(),
            "--port" => {
                opts.port = value()?
                    .to_string_lossy()
                    .parse()
                    .map_err(|e| format!("--port: {e}"))?
            }
            "--state" => opts.state = Some(value()?.into()),
            "--authorized-keys" => opts.authorized_keys = Some(value()?.into()),
            "--workdir" => opts.workdir = Some(value()?.into()),
            "--formwork" => opts.formwork = Some(value()?.into()),
            "--sshd" => opts.sshd = Some(value()?.into()),
            "--sftp-server" => opts.sftp_server = Some(value()?.into()),
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown option {other}\n\n{USAGE}")),
        }
    }
    Ok(opts)
}

fn usage_exit() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2)
}

fn fail(msg: &str) -> ! {
    eprintln!("formwork-ssh: {msg}");
    std::process::exit(1)
}
