# formwork-ssh: an SSH launch environment inside one Formwork sandbox

`formwork-ssh serve` runs OpenSSH's `sshd` as **you**: no root, no system service, its own port and host
key. It confines every session to one long-lived `formwork run`: shells, commands, and the
`sftp-server` that file transfers use. A Claude client can then use your machine (Linux or macOS) as
an SSH launch environment: Claude Desktop's SSH environments, or `claude` in an SSH terminal. Whatever
runs there runs behind Formwork's kernel walls and egress rules, not with your full account.

```
ssh client ──► sshd (you, unconfined: auth, crypto, channels; forwarding off)
                │ ForceCommand
                ▼
              formwork-ssh login ──(session's stdio / a pty, over a Unix socket)──┐
                                                                                  ▼
              formwork run --blueprint … -- formwork-ssh executor ──► $SHELL -c "<command>"
              (one sandbox and one Gateway for the server's life)      $SHELL -l
                                                                       sftp-server
```

## Why one long-lived sandbox

The simplest wrapper would run `formwork run -- $SHELL -c "$SSH_ORIGINAL_COMMAND"` per command. But a
`formwork run` ends when its command does, and its Gateway with it. Claude Desktop starts its engine
detached, so that it survives a dropped connection. Under host rules that engine would lose its
network the moment the command that launched it returned. Here every session starts inside the same
sandbox. A process a session leaves running keeps its Gateway, egress rules and write walls until the
server stops.

## Quick start

Needs OpenSSH (`sshd`, `sftp-server`, `ssh-keygen`): it ships with macOS, and on Linux it is the
`openssh-server` package. Nothing has to run as root, and the system's own sshd is not touched.

```sh
cargo install --path crates/formwork-cli          # formwork on PATH
cargo install --path crates/formwork-ssh         # formwork-ssh on PATH

mkdir -p ~/.local/state/formwork-ssh
cp ~/.ssh/id_ed25519.pub ~/.local/state/formwork-ssh/authorized_keys   # the key you'll connect with

# Any blueprint and `formwork run` overrides go after `--`:
formwork-ssh serve -- --blueprint profiles/default.toml --rule 'readwrite:~/code/**'
```

Then connect with `ssh -p 2222 $USER@127.0.0.1`. `serve` prints the host key fingerprint and a
`~/.ssh/config` entry. Options: `--listen` (default `127.0.0.1`), `--port` (2222), `--state`,
`--authorized-keys`, `--workdir` (what `$CWD` means in the blueprint), and `--formwork`, `--sshd`,
`--sftp-server` to name binaries.

`cargo test --workspace` (or `-p formwork-ssh` after `cargo build -p formwork-cli`) checks a machine
end to end, run as a regular user: each test starts `serve` on a free port with throwaway keys and
drives it with the real `ssh` and `sftp` clients. Without OpenSSH, or as root, the tests skip and
say why.

## As a Claude launch environment

`examples/blueprints/claude-code-ssh.toml` is Claude Code's own blueprint (`claude-code.toml`:
host-scoped egress through the Gateway, its `~/.claude` state) plus what Claude Desktop needs on a
remote host:
- `~/.ccd` and the `claude-cli-nodejs` cache;
- `~/.claude.json`;
- GETs to `downloads.claude.ai`, so the remote can install and update Claude Code.

```sh
mkdir -p ~/.claude ~/.ccd ~/.cache/claude-cli-nodejs ~/code && touch ~/.claude.json   # Linux: see below
formwork-ssh serve -- --blueprint examples/blueprints/claude-code-ssh.toml --rule 'readwrite:~/code/**'
```

On the client, add the printed entry to `~/.ssh/config` (point `HostName` at this machine; serve with
`--listen 0.0.0.0` to accept connections from other hosts). Then in Claude Desktop open the
environment selector, choose **SSH**, add the host `formwork-sandbox`, and pick a folder under `~/code`.
Desktop's requirements are met:
- SFTP sees the same home directory as the shell.
- One connection carries many channels.
- Commands run through a POSIX login shell.
- No forwarding is needed.

The tests above run on Linux and macOS in CI. By hand, on Linux, `claude` 2.1 has also been run over
SSH inside the sandbox, reaching `api.anthropic.com` through the Gateway with TLS inspected and
writing `~/.claude` and `~/.claude.json`. Claude Desktop itself has not been driven against it. If its
engine cannot reach the API, check whether it kept the session's `HTTPS_PROXY` and
`NODE_EXTRA_CA_CERTS`.

## What is and is not inside the wall

- **Inside:** every shell, command and SFTP transfer, and everything they start.
- **Outside, as you:**
  - `sshd`, which checks keys and carries bytes;
  - `formwork-ssh serve` and `login`, which pass descriptors and exit statuses and act on nothing
    the sandbox sends them.
- **Closed in `sshd_config`:** TCP, agent, X11 and Unix-socket forwarding (each would reach the
  network from sshd, outside the sandbox), `~/.ssh/rc`, and `~/.ssh/environment`.
- **Withheld from the sandbox:** the state directory (host key, `authorized_keys`, `sshd_config`, the
  login socket). `serve` adds `deny:<state dir>/**` to every run, and a deny is terminal.
- **Your shell's startup files run outside the sandbox.** sshd starts `ForceCommand` through your
  login shell: bash reads `~/.bashrc` for SSH commands, zsh reads `~/.zshenv`, fish its
  `config.fish`. If a session could write them, it could run code unconfined at the next login.
  Keep them outside every write grant (`claude-code-ssh.toml` grants no write that covers them), or
  write-protected when a grant does cover them (`profiles/default.toml` lists the bash and zsh files
  in `write-subtract`). Check with `formwork explain --blueprint … ~/.bashrc`.
- All sessions share one sandbox. That is what keeps a detached engine's Gateway alive, and it
  means sessions can see and signal each other's processes, as they could as your user anyway.

## Limits

- **Linux terminals need devpts `gid=5`.** sshd, not running as root, can only take a terminal that
  is already group `tty`. Standard distributions and Docker mount `/dev/pts` that way, and macOS does
  the equivalent. Where it is not, `serve` warns at start: terminal sessions are refused, while
  commands and SFTP still work. Remount devpts with `gid=5,mode=620`, or add yourself to `tty`.
- **Linux grants are rooted at paths that exist when the sandbox starts.** Create the directories a
  blueprint grants before `serve`, or writes under them are refused. This includes `~/.claude.json`.
- **Stopping the server ends the sandbox:**
  - terminals hang up;
  - the Gateway stops, so processes left running lose their network;
  - the executor exits once `serve` is gone, even if `serve` was killed outright;
  - connections already open stay open, as with any sshd, but every new session on them is refused.

  On Linux sshd goes too. On macOS an sshd left by a killed `serve` keeps the port and refuses every
  session ("the sandbox is not running"): stop it before starting `serve` again.
- The executor reaps processes that sessions orphan. `formwork run` is a child subreaper on Linux,
  and the executor takes that role so they don't linger as zombies.
