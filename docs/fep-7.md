# FEP-7 (landed): an SSH launch environment, every session inside one Formwork sandbox

**Formwork Enhancement Proposal 7 — landed.** Companion to `formwork.md` (design + end-to-end
spec) and `constitution.md` (doctrine). It builds on FEP-5 and FEP-6 for egress: a session reaches
the network only through the Gateway of the `formwork run` it runs in.

**Status.** Written after the build, as its design record: the code is
`crates/formwork-ssh/src/{main,serve,login,executor,wire}.rs`, the user guide is
`crates/formwork-ssh/README.md`, and the example blueprint is
`examples/blueprints/claude-code-ssh.toml`. The requirements (§6) and tests (§7) are folded into
`formwork.md` (§5.3, §7.13, §10), anchored there, and code cites them bare; where this document and
`formwork.md` disagree, `formwork.md` governs. This FEP mints [FW-ISO19](../formwork.md#fw-iso19)–[FW-ISO23](../formwork.md#fw-iso23) and
[FW-E2E-107](../formwork.md#fw-e2e-107)–[FW-E2E-112](../formwork.md#fw-e2e-112), continuing the sequences from `FW-ISO18` and `FW-E2E-106`. The tests
pass on Ubuntu 22.04 and 24.04 and on macOS 15 (arm64 and Intel) in CI; the workflow's macOS 14
job no longer gets a runner. On Linux they also ran by hand, as did Claude Code over SSH. Claude Desktop has not been driven against the server
(§9).

---

## 1. Problem

Claude can use another machine as its launch environment over SSH: Claude Desktop's SSH
environments, or `claude` run in an SSH terminal. Whatever the agent runs there runs as the account
it logged into, with that account's files, credentials and network. Formwork exists to put such a
session behind kernel walls and an egress gateway, but `formwork run` wraps a command on the
local machine; nothing wraps what arrives over SSH.

The goal: a user, without root, turns their own Linux or macOS machine into an SSH host whose every
session (shell, command and file transfer) runs confined by a blueprint they choose.

### 1.1 Constraints this FEP holds to

- **No root, no system change.** The server runs as the user, on its own port, with its own host
  key; the system's `sshd` and its configuration are not touched.
- **Both platforms.** Linux and macOS, with the same behaviour where the platforms allow.
- **Reuse.** The agent's real toolchain runs in the session unchanged (the reuse thesis,
  `formwork.md` §1). That includes a POSIX login shell and a real SFTP server.
- **The `formwork` binary's trust base does not grow.** Nothing here is linked into it.
- **Growth.** No new third-party crate, blueprint field, `formwork` flag or profile.

### 1.2 What a Claude client needs from an SSH host

From Claude Desktop's documentation of SSH environments, and from running Claude Code over SSH
here:

- an SFTP subsystem that sees the same home directory as the shell (Desktop uploads with it);
- many channels on one connection (Desktop multiplexes commands);
- a POSIX login shell for commands;
- no port or agent forwarding;
- writes to `~/.claude`, `~/.claude.json`, `~/.ccd` and the `claude-cli-nodejs` cache
  (`~/.cache` on Linux, `~/Library/Caches` on macOS), and GETs to `downloads.claude.ai` to install
  and update Claude Code under `~/.claude/remote`;
- **an engine that outlives the command that started it.** Desktop starts its engine detached, so
  that it survives a dropped connection, and reconnects to it later.

The last point shapes the design (§3.1).

---

## 2. Alternatives

### 2.1 An SSH server written for Formwork

A Rust SSH server (`russh` or similar) would let Formwork control every channel directly. It was
considered first and dropped:
- it brings a protocol and cryptography stack into the workspace, Growth's hardest no;
- it would reimplement key authentication, terminals, channel multiplexing and SFTP, each a source
  of subtle difference from what clients expect.

OpenSSH ships with macOS and is a package on every Linux distribution; it is audited, and clients
are tested against it.

### 2.2 The system `sshd` with a `ForceCommand`

A `Match User` block in `/etc/ssh/sshd_config` with `ForceCommand formwork run …` needs root,
changes every login for that user (including the user's own), and cannot be undone by stopping a
program. Rejected by §1.1.

### 2.3 One `formwork run` per command

The simplest wrapper is `ForceCommand formwork run --blueprint … -- $SHELL -c
"$SSH_ORIGINAL_COMMAND"`, under a user-run `sshd`. Each command gets a sandbox and a Gateway that
end with it. A detached engine (§1.2) then loses its network the moment the command that launched
it returns: its proxy variables point at a Gateway that has gone. It also pays a `formwork run`
start and a fresh session CA per command. Rejected for one long-lived sandbox (§3.1).

### 2.4 A container or VM

A container behind SSH confines as well, and more. It is not the reuse thesis: the agent would not
see the user's toolchain, files and caches, only an image's. It needs a container runtime, root on
Linux, or a VM on macOS.

---

## 3. Design

### 3.1 Processes

```
ssh client ──► sshd (the user, unconfined: auth, crypto, channels; forwarding off)
                │ ForceCommand
                ▼
              formwork-ssh login ──(session's stdio or a pty, over a Unix socket)──┐
                                                                                   ▼
              formwork run <operator's args> --rule deny:<state>/** -- formwork-ssh executor
              (one sandbox and one Gateway for the server's life)
                                                     └─► $SHELL -c "<command>" | $SHELL -l | sftp-server
```

`formwork-ssh serve` starts two long-lived children and supervises them:

1. **The executor**, inside `formwork run` with the operator's blueprint and overrides. It starts
   every session's program, so every program is confined by the same sandbox and reaches the
   network through the same Gateway. A program a session leaves running keeps both until the
   server stops ([FW-ISO19](../formwork.md#fw-iso19), [FW-ISO20](../formwork.md#fw-iso20)).
2. **`sshd`**, OpenSSH's, as the user, in the foreground (`-D -e`) with a configuration `serve`
   writes at every start (§3.2).

`sshd` runs every channel through `ForceCommand formwork-ssh login`, which runs unconfined, as the
user, and does nothing but carry the session into the executor (§3.3).

### 3.2 The generated `sshd_config`

| Setting | Why |
|---|---|
| `Port`, `ListenAddress`, `HostKey`, `PidFile none` | its own port, key and no pid file outside the state directory |
| `UsePAM no`, `AllowUsers <user>`, `AuthenticationMethods publickey`, `PasswordAuthentication no`, `AuthorizedKeysFile <state>/authorized_keys` | only the user, only by key, only keys the operator put in the state directory; PAM needs root |
| `DisableForwarding yes`, `PermitTunnel no` | TCP, agent, X11 and stream-local forwarding would reach the network or local sockets from `sshd`, outside the sandbox ([FW-ISO21](../formwork.md#fw-iso21)) |
| `PermitUserRC no`, `PermitUserEnvironment no` | `~/.ssh/rc` would run, and `~/.ssh/environment` apply, outside the sandbox ([FW-ISO21](../formwork.md#fw-iso21)) |
| `AcceptEnv LANG LANGUAGE LC_* COLORTERM` | locale and colour from the client, nothing else |
| `MaxSessions 64`, `ClientAliveInterval 30` | Desktop multiplexes channels; dead clients are noticed |
| `ForceCommand exec <self> login --socket <state>/login.sock` | every channel, subsystems included, goes through `login` |
| `Subsystem sftp <system sftp-server>` | under `ForceCommand` the subsystem request arrives as `SSH_ORIGINAL_COMMAND`, so `sftp-server` runs in the sandbox like any command |

`serve` refuses paths containing whitespace or quotes: `sshd_config` has no quoting for them, and
`ForceCommand` runs through a shell.

### 3.3 Carrying a session in

`login` connects to `<state>/login.sock` and sends a `Launch` frame: the argument vector (the
user's shell with `-c` and `SSH_ORIGINAL_COMMAND`, or a login shell with `-` in `argv[0]`), the
session's environment, the working directory, and whether it has a terminal. Without a terminal it
attaches its own descriptors 0, 1 and 2, which are `sshd`'s channel pipes; with one it attaches a
fresh pty (§3.4). The executor answers `Started`, then `Exited` with the code or signal, which
`login` returns to `sshd`. `login` forwards the signals it receives as `Control::Signal`.

**`serve` accepts, the executor never does.** `serve` owns the listening socket, accepts each
connection outside the sandbox, and passes the connected descriptor to the executor over a
socketpair made before the sandbox started. The sandbox therefore never binds or accepts on a
pathname socket: Seatbelt's rules for that differ by macOS version, and the socket lives in the
state directory the sandbox is denied (§3.6).

Frames are a 4-byte big-endian length and JSON (`serde_json`, already a workspace dependency), with
descriptors attached by `SCM_RIGHTS` to the first byte. A frame is capped at 16 MiB, above
`ARG_MAX`, which bounds what `sshd` can hand `login` at all. A command that is not UTF-8 is refused
rather than run as something else.

### 3.4 Terminals

`sshd`'s pty is already the controlling terminal of `login`'s session, and a terminal cannot be
the controlling terminal of two sessions. The executor's program needs its own session (for job
control, and so it can be hung up), so `login` opens a fresh pty, gives the executor the follower
side, and relays between it and `sshd`'s terminal: raw mode on `sshd`'s side, window size copied at
start and on `SIGWINCH`, and the follower hung up when the client goes. The executor starts the
program with `setsid` and `TIOCSCTTY`.

### 3.5 The executor

- **Environment.** A program's environment is the executor's, which Formwork built from the
  blueprint's env posture and to which the Launcher added the Gateway's proxy variables and the
  session temp directory. From the session it takes only `TERM`, `COLORTERM`, `LANG`, `LANGUAGE`,
  `LC_*`, `SSH_CONNECTION` and `SSH_CLIENT`.
- **Working directory.** The user's home, as with any `sshd`. `--workdir` sets the executor's
  directory, which is what `$CWD` means in the blueprint.
- **Orphans.** On Linux `formwork run` makes itself a child subreaper, so orphaned descendants are
  re-parented to it, and it does not reap them; they would stay zombies for the server's life. The
  executor makes itself the subreaper instead and reaps every exited child that is not a session
  program, which a session thread waits for. A peek with `waitid(WNOWAIT)` tells the two apart, and
  the set of session programs is locked across `spawn` so a fast exit cannot be reaped by the wrong
  thread. The fix belongs in `formwork run` (§9).

### 3.6 Server state is withheld

`serve` adds `--rule deny:<state>/**` after the operator's arguments. A `deny` is terminal
([FW-CAP8](../formwork.md#fw-cap8)), so no blueprint can grant the host key, `authorized_keys`, `sshd_config` or the login
socket to a session ([FW-ISO22](../formwork.md#fw-iso22)). Without it, a session could add a key, or read the host key and
impersonate the server.

The rule ends in `/**`. A bare directory target denies only the directory itself: `formwork explain`
shows a file inside it still granted, and the macOS compile emits a Seatbelt `literal`, not a
`subpath`. The first macOS CI run caught this: with `deny:<state>`, FW-E2E-108 read the host key
on macOS, while on Linux the kernel refused the directory's contents anyway. That Linux and macOS
difference is a Formwork question, not this FEP's (§9).

### 3.7 Start and stop

`serve` creates the state directory (mode 0700), generates an ed25519 host key on first start,
binds the login socket (0600), and writes `sshd_config`. It starts the executor in its own process
group and waits up to 60 s for its ready frame. It then starts `sshd`, and connects to the listen
address until `sshd` answers before it prints the host-key fingerprint, a `~/.ssh/config` entry and
"listening on". If `formwork run` refuses the blueprint, or the platform cannot confine, the
executor never becomes ready and `serve` exits with `formwork run`'s message.

On `SIGINT`, `SIGTERM` or `SIGHUP`, or when either child exits, `serve` stops `sshd`, signals the
executor's process group, and removes the socket. The executor also exits when the socketpair
closes, so a `serve` killed outright leaves no sandbox behind. On Linux `sshd` is started with
`PR_SET_PDEATHSIG` and goes too. On macOS an `sshd` left by a killed `serve` keeps the port, but
each login finds no executor and fails ([FW-ISO23](../formwork.md#fw-iso23)).

### 3.8 The Claude blueprint

`examples/blueprints/claude-code-ssh.toml` extends `claude-code.toml` (host-scoped egress through
the Gateway, `~/.claude`) with the writes and the one host of §1.2. Run by hand on Linux, Claude
Code 2.1 reached `api.anthropic.com` through the Gateway with TLS inspected, wrote `~/.claude` and
`~/.claude.json`, and fetched from `downloads.claude.ai`; only its telemetry host was refused.

### 3.9 Limits

- **Linux terminals need `devpts` mounted with `gid=5`.** `sshd`, not running as root, can only
  take a terminal already in group `tty`. Standard distributions and Docker mount it so; where not,
  `serve` warns at start and terminal sessions are refused, while commands and SFTP still work.
- **The user's shell startup files run outside the sandbox.** `sshd` runs `ForceCommand` through the
  user's login shell, which reads `~/.bashrc` (bash, for SSH commands), `~/.zshenv` (zsh) or
  `config.fish` (fish) before `login` starts. A session that can write one can run code unconfined
  at the next login. `claude-code-ssh.toml` grants no write that covers them, and
  `profiles/default.toml` write-subtracts the bash and zsh files; the README tells operators to
  check with `formwork explain`. Enforcing it is §9.
- **Sessions share one sandbox.** They can see and signal each other's processes, as they could as
  the user; that sharing is what keeps a detached engine's Gateway alive.
- **Linux grants are rooted at paths that exist when the sandbox starts** (Landlock): directories a
  blueprint grants must exist before `serve`.

---

## 4. Surface changes (each measured against Growth)

**A new crate, `crates/formwork-ssh`, with one binary.** Growth's default is no to a new entry
point. The alternatives were:
- a `formwork ssh` subcommand, which would put code that drives `sshd` and relays terminals into the
  binary that holds brokered credentials;
- a script under `examples/`, which CI would not build, lint or test on every runner (the first
  version of this work was an out-of-workspace crate under `examples/ssh`, for that reason moved
  here).

The crate links no Formwork crate. It drives the `formwork` binary as a subprocess, so it adds
nothing to that binary's trust base. The constitution's Layers section names it as a second
application shell beside `formwork-cli`.

**Dependencies.** None new: `libc`, `serde` and `serde_json` are already workspace dependencies.
The lockfile gains only the crate's own entry.

**Blueprint, CLI, profiles, report.** No new field, `formwork` flag, profile or capability key. One
new example blueprint.

**CI.** The Linux jobs install `openssh-server` so the tests have `sshd` and `sftp-server`;
macOS ships both.

**Release.** `release.yml` builds `formwork` alone, so `formwork-ssh` is installed from source
(`cargo install --path crates/formwork-ssh`). The constitution's "a release binary is
self-contained" holds for `formwork`; shipping `formwork-ssh` is §9.

---

## 5. Decisions (recorded per constitution Precedence & Conflicts)

- **The ISO family, not a new one.** The requirement families are a closed list, and a new family
  is a Concepts amendment. What this FEP requires is that remote sessions are confined, and
  confined completely: an OS-isolation obligation. A server-specific family would hold five rows.
- **OpenSSH, not a Formwork SSH server** (§2.1).
- **One sandbox for the server's life, not one per command** (§2.3). The cost is that sessions share
  a sandbox (§3.9).
- **`serve` accepts; the sandbox never listens** (§3.3).
- **Relay a fresh pty rather than hand over `sshd`'s** (§3.4). The relay costs a copy per byte; a
  terminal's throughput is not the bottleneck of an agent session.
- **The executor reaps orphans** (§3.5), working around `formwork run`'s subreaper rather than
  changing `formwork-cli` in this FEP.
- **Fail closed.** A login that cannot reach the executor fails; there is no fallback to running
  the command unconfined ([FW-ISO23](../formwork.md#fw-iso23)). A command that is not UTF-8 is refused, not replaced by a
  login shell.
- **Operator messages go to stderr with `eprintln!`.** `serve`'s fingerprint, configuration entry and
  warnings are its product output, as `explain`'s prose is `formwork`'s (constitution,
  Observability). A `tracing` subscriber would add a dependency to a crate that has none.
- **The tests run as the user and skip as root.** `sshd` run as root behaves differently from the
  user's own `sshd`, and the point is the user's case. Under `FW_REQUIRE_EXERCISED=1`, as in CI,
  a skip fails the run.

---

## 6. Requirements (folded into `formwork.md`)

Defined in `formwork.md` §5.3, anchored there, with their traceability in its §10:

- [FW-ISO19](../formwork.md#fw-iso19): confined remote sessions;
- [FW-ISO20](../formwork.md#fw-iso20): one session for the server's life;
- [FW-ISO21](../formwork.md#fw-iso21): no unconfined SSH channel;
- [FW-ISO22](../formwork.md#fw-iso22): server state withheld;
- [FW-ISO23](../formwork.md#fw-iso23): no session without the sandbox.

---

## 7. Verification

The tests are defined in `formwork.md` §7.13 and built in `crates/formwork-ssh/tests/serve.rs`.
Each starts `serve` with throwaway keys and a fresh state directory on a free loopback port, and
drives it with the real `ssh` and `sftp` clients.

| Test | Proves |
|---|---|
| [FW-E2E-107](../formwork.md#fw-e2e-107) | output, stderr, stdin and status pass through; SFTP round-trips; writes outside the project are refused over `ssh` and over `sftp` |
| [FW-E2E-108](../formwork.md#fw-e2e-108) | a session can neither read the host key nor add a key |
| [FW-E2E-109](../formwork.md#fw-e2e-109) | a local forward carries nothing, and `sshd` logs the refusal |
| [FW-E2E-110](../formwork.md#fw-e2e-110) | a terminal session has a terminal and returns its status; its program dies with the client |
| [FW-E2E-111](../formwork.md#fw-e2e-111) | a process left running fetches through the Gateway after its command returned, and still cannot write outside |
| [FW-E2E-112](../formwork.md#fw-e2e-112) | with `serve` killed, a login runs nothing |

Two of the tests were checked against a broken server, to show they can fail. With a `formwork`
that drops the `deny:<state>/**` rule, FW-E2E-108 fails. With the egress rule naming the wrong port,
FW-E2E-111 fails on the Gateway's refusal.

By hand, on Linux:
- twelve channels on one ControlMaster connection all ran;
- a 120 KiB command ran;
- a script on stdin with no terminal ran in a login shell and returned its status;
- stopping the server hung up an open terminal session;
- Claude Code over SSH, as §3.8 describes.

---

## 8. Amendments (applied on landing)

- `formwork.md`: [FW-ISO19](../formwork.md#fw-iso19)–[FW-ISO23](../formwork.md#fw-iso23) in §5.3; §7.13 with [FW-E2E-107](../formwork.md#fw-e2e-107)–[FW-E2E-112](../formwork.md#fw-e2e-112);
  their §10 rows; step 13 in §12.
- `constitution.md`, Layers: `formwork-ssh` as a second application shell that links no Formwork
  crate.
- `docs/STATUS.md`: the FEP-7 row.
- `examples/README.md`: the new blueprint.

---

## 9. Open questions

- **Claude Desktop end to end.** Desktop has not been driven against the server. The open point is
  whether its detached engine keeps the session's `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS`, or
  rebuilds its environment from `~/.claude/settings.json`; if the latter, that file needs the
  Gateway's values.
- **Shell startup files.** `serve` could add write-subtracts for the login shell's startup files to
  every run, as it adds `deny:<state>/**`, instead of leaving it to the blueprint (§3.9).
- **`formwork run` should reap.** Its Linux subreaper leaves orphans as zombies; once it reaps,
  the executor's reaper goes.
- **Release packaging.** Whether `formwork-ssh` ships beside `formwork` in release archives.
- **What a directory `deny` covers.** `deny:<dir>` denies the directory alone on macOS, as
  `explain` reports, but its contents too on Linux, so the platforms disagree (`FW-XR6`). The
  examples in `formwork.md` and `formwork run --help` (`deny:~/.ssh`) read as if they cover the
  contents. Either a bare directory should mean its subtree everywhere, or the examples and Linux
  should change.
- **One FW-E2E-110 failure on macOS 15.** `login` reported that the executor closed a terminal
  session before replying; it did not recur in the next runs, nor in 33 runs on Linux. A failing
  test now prints `serve`'s log, which holds the executor's reason.
- **macOS `sshd` outliving a killed `serve`.** macOS has no `PR_SET_PDEATHSIG`; a watcher process or
  a kqueue `NOTE_EXIT` on `serve` would close the gap. Logins already fail closed.
