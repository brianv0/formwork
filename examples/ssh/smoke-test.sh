#!/usr/bin/env bash
# End-to-end check of formwork-ssh on this machine: starts `serve` as you on a spare port, with a
# throwaway state directory and client key, connects with the real ssh and sftp clients, and
# probes what must work and what the sandbox must refuse. Leaves your ~/.ssh untouched.
#
#   examples/ssh/smoke-test.sh
#
# FORMWORK and FORMWORK_SSH name prebuilt binaries; otherwise both are built from this checkout.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
[ "$(id -u)" -ne 0 ] || { echo "run this as a regular user: sshd behaves differently as root"; exit 2; }
for tool in ssh sftp ssh-keygen python3; do
    command -v "$tool" >/dev/null || { echo "missing $tool"; exit 2; }
done

if [ -z "${FORMWORK:-}" ]; then
    (cd "$REPO" && cargo build -q -p formwork-cli) || exit 2
    FORMWORK="$REPO/target/debug/formwork"
fi
if [ -z "${FORMWORK_SSH:-}" ]; then
    (cd "$HERE" && cargo build -q) || exit 2
    FORMWORK_SSH="$HERE/target/debug/formwork-ssh"
fi

# Under $HOME, not /tmp: sshd's StrictModes refuses keys under a world-writable directory.
WORK="$(mktemp -d "$HOME/.formwork-ssh-smoke.XXXXXX")"
STATE="$WORK/state"
PROJECT="$WORK/project"
mkdir -p "$STATE" "$PROJECT"
chmod 700 "$WORK" "$STATE"
ssh-keygen -q -t ed25519 -N "" -C smoke -f "$WORK/client_key"
cp "$WORK/client_key.pub" "$STATE/authorized_keys"
PORT=$((20000 + RANDOM % 20000))

"$FORMWORK_SSH" serve --port "$PORT" --state "$STATE" --workdir "$PROJECT" --formwork "$FORMWORK" \
    -- --blueprint "$REPO/profiles/default.toml" --rule 'readwrite:$CWD/**' >"$WORK/serve.log" 2>&1 &
SERVE=$!
cleanup() {
    kill "$SERVE" 2>/dev/null
    wait "$SERVE" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

for _ in $(seq 1 100); do
    grep -q "listening on" "$WORK/serve.log" && break
    kill -0 "$SERVE" 2>/dev/null || break
    sleep 0.2
done
if ! grep -q "listening on" "$WORK/serve.log"; then
    echo "serve did not start:"; cat "$WORK/serve.log"; exit 1
fi

OPTS=(-p "$PORT" -i "$WORK/client_key" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
remote() { ssh "${OPTS[@]}" "$(id -un)@127.0.0.1" "$@"; }

PASS=0 FAIL=0
check() { # check <name> <expected> <actual>
    if [ "$2" = "$3" ]; then PASS=$((PASS + 1)); echo "ok    $1"
    else FAIL=$((FAIL + 1)); echo "FAIL  $1"; echo "      expected: $2"; echo "      got:      $3"; fi
}

check "a command runs and its output returns" "hello" "$(remote echo hello)"
remote 'exit 7'; check "the exit status returns" "7" "$?"
check "stdin reaches the command" "ABC" "$(printf abc | remote 'tr a-z A-Z')"
check "stderr returns separately" "err" "$(remote 'echo err >&2' 2>&1 >/dev/null)"
check "the session starts in the home directory" "$HOME" "$(remote pwd)"
check "the project is writable" "written" \
    "$(remote "echo written > '$PROJECT/f' && cat '$PROJECT/f'")"
check "outside the project is not" "refused" \
    "$(remote "{ echo x > '$WORK/outside'; } 2>/dev/null && echo written || echo refused")"
check "the host key is unreadable from a session" "refused" \
    "$(remote "cat '$STATE/ssh_host_ed25519_key' >/dev/null 2>&1 && echo read || echo refused")"

printf 'sftp\n' >"$WORK/upload"
printf 'put %s %s\nget %s %s\n' "$WORK/upload" "$PROJECT/up" "$PROJECT/up" "$WORK/down" |
    sftp -b - -P "$PORT" "${OPTS[@]:2}" "$(id -un)@127.0.0.1" >/dev/null 2>&1
check "sftp round-trips a file" "sftp" "$(cat "$WORK/down" 2>/dev/null)"
printf 'put %s %s\n' "$WORK/upload" "$WORK/outside" |
    sftp -b - -P "$PORT" "${OPTS[@]:2}" "$(id -un)@127.0.0.1" >/dev/null 2>&1
check "sftp writes are confined too" "absent" "$([ -e "$WORK/outside" ] && echo present || echo absent)"

ssh "${OPTS[@]}" -o ExitOnForwardFailure=yes -f -N -L "$((PORT + 1)):127.0.0.1:$PORT" \
    "$(id -un)@127.0.0.1" 2>/dev/null
check "port forwarding is refused" "refused" \
    "$(python3 -c "import socket,sys
s=socket.create_connection(('127.0.0.1',$((PORT + 1))),3)
s.settimeout(3)
try: print('open' if s.recv(4) else 'refused')
except Exception: print('refused')" 2>/dev/null || echo refused)"
pkill -f "$((PORT + 1)):127.0.0.1:$PORT" 2>/dev/null

if grep -q "will refuse terminal sessions" "$WORK/serve.log"; then
    echo "skip  terminal session (serve warned that sshd cannot take a terminal here)"
else
    TTY_OUT="$(python3 - "$PORT" "$WORK/client_key" "$(id -un)" <<'EOF'
import os, pty, select, sys, time
port, key, user = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", ["ssh", "-tt", "-p", port, "-i", key, "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null", f"{user}@127.0.0.1"])
out = b""
def pump(t):
    global out
    end = time.time() + t
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                return
            if not data:
                return
            out += data
pump(1.5)
os.write(fd, b"[ -t 0 ] && echo TTY-YES; exit 5\r")
pump(3)
_, status = os.waitpid(pid, 0)
print("TTY-YES" in out.decode(errors="replace"), os.waitstatus_to_exitcode(status))
EOF
)"
    check "a terminal session gets a terminal and its exit status" "True 5" "$TTY_OUT"
fi

remote "nohup sh -c 'sleep 2; echo survived > \"$PROJECT/detached\"' >/dev/null 2>&1 </dev/null &"
sleep 4
check "a detached process outlives its ssh command" "survived" "$(cat "$PROJECT/detached" 2>/dev/null)"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || { echo "--- serve log"; cat "$WORK/serve.log"; exit 1; }
