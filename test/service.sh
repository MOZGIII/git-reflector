#!/usr/bin/env bash
# Service test: `git-reflector service install`, `status` and `uninstall` against a real systemd,
# as a user with a user manager of their own.
# Needs root and a running systemd, and adds a user "tester": it runs only in the throwaway
# Debian container test/service-in-docker.sh starts, and refuses to run anywhere else.
#   usage: test/service.sh [path/to/git-reflector]
set -euo pipefail
. "$(dirname "$0")/sandbox.sh"

HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$HERE/target/debug/git-reflector}
PASS=0; FAIL=0
ok()  { echo "  ok   $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL $*"; FAIL=$((FAIL+1)); }
expect_ok()   { local d=$1; shift; if out=$("$@" 2>&1); then ok "$d"; else bad "$d"; sed 's/^/       /' <<<"$out"; fi; }
expect_fail() { local d=$1; shift; if out=$("$@" 2>&1); then bad "$d (unexpectedly succeeded)"; sed 's/^/       /' <<<"$out"; else ok "$d"; fi; }
expect_is()   { local d=$1 want=$2 got; shift 2; got=$("$@" 2>&1) || true
  if [ "$got" = "$want" ]; then ok "$d"; else bad "$d (got: $got)"; fi; }

UNIT=git-reflector.service
id tester >/dev/null 2>&1 || useradd -m tester
TESTER_UID=$(id -u tester)
# Lingering starts the user's manager without a login, which is how a service outlives one.
loginctl enable-linger tester
# Runs "$@" as the user, in reach of their manager.
as_tester() { runuser -u tester -- env HOME=/home/tester XDG_RUNTIME_DIR="/run/user/$TESTER_UID" "$@"; }
user_ctl() { as_tester systemctl --user "$@"; }
# Waits for "$@" to succeed, for ten seconds at most.
wait_for() { for _ in $(seq 1 100); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.1; done; return 1; }
wait_for user_ctl is-system-running || { echo "the user's systemd didn't come up" >&2; exit 1; }
# The reflector answers on its port with its SSH version line.
answers() { timeout 2 bash -c 'read -r line < /dev/tcp/127.0.0.1/2222 && [[ $line == SSH-2.0-* ]]'; }
main_pid() { user_ctl show -p MainPID --value "$UNIT"; }

UNIT_FILE=/home/tester/.config/systemd/user/$UNIT
CONFIG=/home/tester/.config/git-reflector/config.toml

echo "== install"
expect_ok "init writes the starter config" as_tester "$BIN" init
# The control API in its default place, which under systemd is the user's runtime directory.
as_tester sed -i 's/^# control_socket = true$/control_socket = true/' "$CONFIG"
if out=$(as_tester "$BIN" service install 2>&1); then ok "service install succeeds"
else bad "service install"; sed 's/^/       /' <<<"$out"; fi
if grep -q "installed $UNIT_FILE" <<<"$out" && grep -q '^\$ systemctl --user enable' <<<"$out"; then
  ok "install says what it ran and where the unit went"
else bad "install's output"; sed 's/^/       /' <<<"$out"; fi
expect_ok "the unit file is there" test -f "$UNIT_FILE"
expect_ok "systemd finds nothing wrong with the unit" as_tester systemd-analyze --user verify "$UNIT_FILE"
if grep -qF "ExecStart=\"$BIN\" \"--config\" \"$CONFIG\" \"serve\"" "$UNIT_FILE"; then
  ok "the unit runs this binary with the user's config"
else bad "the unit's ExecStart"; sed 's/^/       /' "$UNIT_FILE"; fi
expect_is "the service is enabled" enabled user_ctl is-enabled "$UNIT"
expect_ok "the service becomes active" wait_for user_ctl is-active "$UNIT"
expect_ok "the reflector answers on its port" wait_for answers

echo "== control socket"
SOCKET=/run/user/$TESTER_UID/git-reflector/control.sock
expect_ok "the control socket is in the user's runtime directory" wait_for test -S "$SOCKET"
expect_is "its directory is the user's alone" 700 stat -c %a "$(dirname "$SOCKET")"
expect_is "the socket is the user's alone" 600 stat -c %a "$SOCKET"
if out=$(as_tester "$BIN" control state 2>&1) && grep -q '^{"type":"snapshot",' <<<"$out"; then
  ok "the running service answers on it"
else bad "control state"; sed 's/^/       /' <<<"$out"; fi
if out=$("$BIN" -c "$CONFIG" control state 2>&1); then bad "another user was served"; else ok "another user, even root, is turned away or finds no socket of its own"; fi

echo "== status"
if out=$(as_tester "$BIN" service status 2>&1) && grep -q 'active (running)' <<<"$out"; then
  ok "service status shows the running service"
else bad "service status"; sed 's/^/       /' <<<"$out"; fi

echo "== restarts"
FIRST=$(main_pid)
expect_ok "a second install succeeds" as_tester "$BIN" service install
expect_ok "the service is active again" wait_for user_ctl is-active "$UNIT"
SECOND=$(main_pid)
if [ "$SECOND" != "$FIRST" ] && [ "$SECOND" != 0 ]; then ok "a second install restarts the service"
else bad "the second install left the same process ($FIRST, $SECOND)"; fi
kill -9 "$SECOND"
restarted() { local pid; pid=$(main_pid); [ "$pid" != 0 ] && [ "$pid" != "$SECOND" ] && user_ctl is-active "$UNIT"; }
expect_ok "systemd restarts a killed reflector" wait_for restarted
expect_ok "the restarted reflector answers" wait_for answers

echo "== stop"
STARTED=$(date +%s)
expect_ok "systemd stops the service" user_ctl stop "$UNIT"
TOOK=$(( $(date +%s) - STARTED ))
if [ "$TOOK" -lt 10 ]; then ok "the reflector stops on systemd's signal (${TOOK}s)"
else bad "stopping took ${TOOK}s"; fi
expect_is "the stop was a clean exit" success user_ctl show -p Result --value "$UNIT"
expect_ok "the service starts again" user_ctl start "$UNIT"

echo "== socket activation"
SSH_SOCKET=git-reflector.socket; METRICS_SOCKET=git-reflector-metrics.socket; CONTROL_SOCKET=git-reflector-control.socket
UNITS_DIR=$(dirname "$UNIT_FILE")
as_tester sed -i 's/^# metrics_listen = .*$/metrics_listen = "127.0.0.1:9464"/' "$CONFIG"
metrics_answer() { timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9464 && printf "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" >&3 && grep -q "^git_reflector_build_info" <&3'; }
# Who holds the listening socket of a port, by the names of the processes. Asked as the user,
# whose processes they are.
listeners_of() { as_tester ss -Hltnp "sport = :$1" | grep -o '("[^"]*"' | cut -d'"' -f2 | sort -u | xargs; }
# The starts so far came faster than systemd lets a service start, which it counts per unit.
user_ctl reset-failed "$UNIT" || true
if out=$(as_tester "$BIN" service install --socket-activation 2>&1); then ok "install with socket activation succeeds"
else bad "install with socket activation"; sed 's/^/       /' <<<"$out"; fi
for socket in "$SSH_SOCKET" "$METRICS_SOCKET" "$CONTROL_SOCKET"; do
  expect_ok "$socket is there" test -f "$UNITS_DIR/$socket"
  expect_ok "systemd finds nothing wrong with $socket" as_tester systemd-analyze --user verify "$UNITS_DIR/$socket"
  expect_is "$socket is enabled" enabled user_ctl is-enabled "$socket"
  expect_ok "$socket is listened on" wait_for user_ctl is-active "$socket"
done
expect_ok "systemd finds nothing wrong with the service of the sockets" as_tester systemd-analyze --user verify "$UNIT_FILE"
expect_ok "the service becomes active" wait_for user_ctl is-active "$UNIT"
expect_ok "the reflector answers on the socket it was handed" wait_for answers
expect_ok "the metrics answer on theirs" wait_for metrics_answer
expect_is "systemd holds the SSH port along with the reflector" "git-reflector systemd" listeners_of 2222
expect_is "the control socket systemd made is the user's alone" 600 stat -c %a "$SOCKET"
if out=$(as_tester "$BIN" control state 2>&1) && grep -q '^{"type":"snapshot",' <<<"$out"; then
  ok "the control API answers on the socket it was handed"
else bad "control state on a handed socket"; sed 's/^/       /' <<<"$out"; fi
if out=$("$BIN" -c "$CONFIG" control state 2>&1); then bad "another user was served on the handed socket"; else ok "another user is still turned away"; fi
if as_tester journalctl --user -u "$UNIT" --no-pager -n 50 | grep -qi 'in use'; then
  bad "the reflector tried to listen for itself"
else ok "the reflector listened on nothing of its own"; fi
# The sockets are systemd's, so they stay open without the reflector, and a client brings it back.
ACTIVATED=$(main_pid)
expect_ok "systemd stops the service" user_ctl stop "$UNIT"
user_ctl reset-failed "$UNIT" || true
expect_ok "the sockets outlive the service" user_ctl is-active "$SSH_SOCKET"
expect_ok "the control socket's file does too" test -S "$SOCKET"
expect_ok "a client that comes then is answered" answers
again() { local pid; pid=$(main_pid); [ "$pid" != 0 ] && [ "$pid" != "$ACTIVATED" ] && user_ctl is-active "$UNIT"; }
expect_ok "and it was the client that started the reflector" wait_for again
expect_ok "a second install with socket activation succeeds" as_tester "$BIN" service install --socket-activation
expect_ok "the reflector answers after it" wait_for answers
# Back to a reflector that listens for itself.
user_ctl reset-failed "$UNIT" || true
expect_ok "an install without socket activation succeeds" as_tester "$BIN" service install
for socket in "$SSH_SOCKET" "$METRICS_SOCKET" "$CONTROL_SOCKET"; do
  expect_fail "$socket is gone" test -e "$UNITS_DIR/$socket"
  expect_fail "$socket is no longer listened on" user_ctl is-active "$socket"
done
expect_ok "the reflector answers on a port of its own" wait_for answers
expect_is "the reflector alone holds the SSH port" git-reflector listeners_of 2222
expect_ok "the control socket is the reflector's own again" wait_for test -S "$SOCKET"
# With it again, for the uninstall to take away.
expect_ok "an install with socket activation succeeds again" as_tester "$BIN" service install --socket-activation
expect_ok "the reflector answers" wait_for answers

echo "== uninstall"
if out=$(as_tester "$BIN" service uninstall 2>&1) && grep -q "removed $UNIT_FILE" <<<"$out"; then
  ok "service uninstall succeeds"
else bad "service uninstall"; sed 's/^/       /' <<<"$out"; fi
expect_fail "the unit file is gone" test -e "$UNIT_FILE"
expect_fail "the service is no longer active" user_ctl is-active "$UNIT"
expect_fail "the service is no longer enabled" user_ctl is-enabled "$UNIT"
expect_fail "nothing answers on the port" answers
for socket in "$SSH_SOCKET" "$METRICS_SOCKET" "$CONTROL_SOCKET"; do
  expect_fail "$socket is gone with the service" test -e "$UNITS_DIR/$socket"
  expect_fail "$socket is no longer listened on" user_ctl is-active "$socket"
done
expect_fail "the control socket's file is gone" test -e "$SOCKET"
expect_ok "a second uninstall is no error" as_tester "$BIN" service uninstall

echo "== a socket handed down by something else"
# Whatever speaks systemd's protocol can hand the reflector its socket. A single socket that
# doesn't carry one of the reflector's names is the SSH server's, whatever the configuration's
# `listen` says.
as_tester timeout 10 systemd-socket-activate -l 127.0.0.1:2223 "$BIN" --config "$CONFIG" serve >/dev/null 2>&1 &
answers_handed() { timeout 2 bash -c 'read -r line < /dev/tcp/127.0.0.1/2223 && [[ $line == SSH-2.0-* ]]'; }
expect_ok "the reflector answers on the one socket it was handed" wait_for answers_handed
expect_fail "and listens on no port of its own" answers
kill $! 2>/dev/null || true
wait || true

echo; echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ] || { echo "--- journal"; as_tester journalctl --user -u "$UNIT" --no-pager -n 30 || true; exit 1; }
