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

echo "== uninstall"
if out=$(as_tester "$BIN" service uninstall 2>&1) && grep -q "removed $UNIT_FILE" <<<"$out"; then
  ok "service uninstall succeeds"
else bad "service uninstall"; sed 's/^/       /' <<<"$out"; fi
expect_fail "the unit file is gone" test -e "$UNIT_FILE"
expect_fail "the service is no longer active" user_ctl is-active "$UNIT"
expect_fail "the service is no longer enabled" user_ctl is-enabled "$UNIT"
expect_fail "nothing answers on the port" answers
expect_ok "a second uninstall is no error" as_tester "$BIN" service uninstall

echo; echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ] || { echo "--- journal"; as_tester journalctl --user -u "$UNIT" --no-pager -n 30 || true; exit 1; }
