#!/usr/bin/env bash
# Service test for macOS: `git-reflector service install`, `status` and `uninstall` against the
# real launchd, as the user who is logged in, with and without socket activation.
# It runs on the Mac itself, with a binary built there, and installs the user's launch agent
# under the reflector's own name. So it refuses to run where an agent of that name is installed
# already, keeps its configuration and its control socket in a directory of its own, and takes
# away everything it put in place when it ends, however it ends.
#   usage: test/service-macos.sh [path/to/git-reflector]
#   PORT=22622 picks the port the reflector listens on, on 127.0.0.1.
# Written for the bash macOS has, which is 3.2.
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$HERE/target/debug/git-reflector}
PORT=${PORT:-22622}
NAME=git-reflector
TARGET=gui/$(id -u)/$NAME
PLIST=$HOME/Library/LaunchAgents/$NAME.plist
LOG=$HOME/Library/Logs/$NAME.log

if [ "$(uname -s)" != Darwin ]; then
  echo "refusing to run: $(basename "$0") is for macOS and its launchd" >&2; exit 2
fi
if [ -e "$PLIST" ] || launchctl print "$TARGET" >/dev/null 2>&1; then
  echo "refusing to run: a launch agent named $NAME is installed already, and this test would replace it" >&2; exit 2
fi
if nc -z 127.0.0.1 "$PORT" >/dev/null 2>&1; then
  echo "refusing to run: something listens on 127.0.0.1:$PORT already; pick another with PORT=" >&2; exit 2
fi
[ -x "$BIN" ] || { echo "no binary at $BIN; build it, or pass its path" >&2; exit 2; }
BIN=$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")

PASS=0; FAIL=0
ok()  { echo "  ok   $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL $*"; FAIL=$((FAIL+1)); }
expect_ok()   { local d=$1; shift; if out=$("$@" 2>&1); then ok "$d"; else bad "$d"; sed 's/^/       /' <<<"$out"; fi; }
expect_fail() { local d=$1; shift; if out=$("$@" 2>&1); then bad "$d (unexpectedly succeeded)"; sed 's/^/       /' <<<"$out"; else ok "$d"; fi; }
expect_is()   { local d=$1 want=$2 got; shift 2; got=$("$@" 2>&1) || true
  if [ "$got" = "$want" ]; then ok "$d"; else bad "$d (got: $got)"; fi; }
# Waits for "$@" to succeed, for ten seconds at most.
wait_for() { for _ in $(seq 1 100); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.1; done; return 1; }

# A short path: a socket's has to fit in about a hundred bytes. Whole, with symlinks followed,
# as the agent names its files: /tmp is a symlink on macOS.
DIR=$(cd "$(mktemp -d /tmp/gr-svc.XXXXXX)" && pwd -P)
CONFIG=$DIR/config.toml
SOCKET=$DIR/run/control.sock
LOG_WAS_THERE=0; [ -e "$LOG" ] && LOG_WAS_THERE=1
gr() { "$BIN" --config "$CONFIG" "$@"; }
cleanup() {
  gr service uninstall >/dev/null 2>&1 || true
  launchctl bootout "$TARGET" >/dev/null 2>&1 || true
  rm -f "$PLIST"
  [ "$LOG_WAS_THERE" = 1 ] || rm -f "$LOG"
  rm -rf "$DIR"
}
trap cleanup EXIT

# What launchd says of the agent under `key`, such as "state" or "pid".
agent() { launchctl print "$TARGET" 2>/dev/null | sed -n "s/^[[:space:]]*$1 = //p" | head -1; }
installed() { launchctl print "$TARGET" >/dev/null 2>&1; }
running() { [ "$(agent state)" = running ]; }
# The reflector answers on its port with its SSH version line.
answers() { [[ $( (sleep 1) | nc 127.0.0.1 "$PORT" 2>/dev/null | head -1) == SSH-2.0-* ]]; }
port_open() { nc -z 127.0.0.1 "$PORT" >/dev/null 2>&1; }
control_answers() { gr control state 2>/dev/null | grep -q '^{"type":"snapshot",'; }
mode_of() { stat -f %Lp "$1"; }

echo "== install"
expect_ok "init writes the starter config" gr init
sed -i '' "s|^listen = .*|listen = \"127.0.0.1:$PORT\"|; s|^# control_socket = true\$|control_socket = \"$SOCKET\"|" "$CONFIG"
expect_ok "the config is valid" gr validate
if out=$(gr service install 2>&1); then ok "service install succeeds"
else bad "service install"; sed 's/^/       /' <<<"$out"; fi
if grep -q "installed $PLIST" <<<"$out" && grep -q '^\$ launchctl bootstrap' <<<"$out"; then
  ok "install says what it ran and where the agent went"
else bad "install's output"; sed 's/^/       /' <<<"$out"; fi
expect_ok "the agent's file is there" test -f "$PLIST"
expect_ok "launchd finds nothing wrong with it" plutil -lint "$PLIST"
if grep -qF "<string>$BIN</string>" "$PLIST" && grep -qF "<string>$CONFIG</string>" "$PLIST"; then
  ok "the agent runs this binary with this config"
else bad "the agent's arguments"; sed 's/^/       /' "$PLIST"; fi
expect_fail "an agent that listens for itself has launchd make no sockets" grep -q '<key>Sockets</key>' "$PLIST"
expect_ok "the agent runs" wait_for running
expect_ok "the reflector answers on its port" wait_for answers

echo "== control socket"
expect_ok "the control socket is where the config says" wait_for test -S "$SOCKET"
expect_is "its directory is the user's alone" 700 mode_of "$(dirname "$SOCKET")"
expect_is "the socket is the user's alone" 600 mode_of "$SOCKET"
expect_ok "the running service answers on it" wait_for control_answers

echo "== status and log"
if out=$(gr service status 2>&1) && grep -q 'state = running' <<<"$out"; then
  ok "service status shows the running agent"
else bad "service status"; sed 's/^/       /' <<<"$out"; fi
expect_ok "the log says where the reflector listens" grep -q "listening on 127.0.0.1:$PORT" "$LOG"
expect_fail "the log has no colour codes" grep -q $'\x1b' "$LOG"

echo "== restarts"
FIRST=$(agent pid)
expect_ok "a second install succeeds" gr service install
expect_ok "the agent runs again" wait_for running
expect_ok "the reflector answers after it" wait_for answers
SECOND=$(agent pid)
if [ -n "$SECOND" ] && [ "$SECOND" != "$FIRST" ]; then ok "a second install restarts the reflector"
else bad "the second install left the same process ($FIRST, $SECOND)"; fi
kill -9 "$SECOND"
restarted() { local pid; pid=$(agent pid); [ -n "$pid" ] && [ "$pid" != "$SECOND" ] && answers; }
# launchd holds a job that ended badly back for ten seconds before it starts it again.
restarted_in_time() { for _ in $(seq 1 30); do if restarted; then return 0; fi; sleep 1; done; return 1; }
expect_ok "launchd restarts a killed reflector" restarted_in_time

echo "== stop"
STARTED=$(date +%s)
expect_ok "launchd signals the reflector to stop" launchctl kill SIGTERM "$TARGET"
stopped() { [ "$(agent state)" != running ]; }
expect_ok "the reflector stops on the signal" wait_for stopped
TOOK=$(( $(date +%s) - STARTED ))
if [ "$TOOK" -lt 10 ]; then ok "and does so promptly (${TOOK}s)"; else bad "stopping took ${TOOK}s"; fi
expect_is "the stop was a clean exit" 0 agent "last exit code"
sleep 2
expect_ok "a reflector that stopped cleanly isn't started again" stopped
expect_ok "the log says it stopped" grep -q 'stopped' "$LOG"

echo "== uninstall"
expect_ok "service uninstall succeeds" gr service uninstall
expect_fail "the agent's file is gone" test -e "$PLIST"
expect_fail "launchd no longer has the agent" installed
expect_fail "nothing listens on the port" port_open

echo "== socket activation"
if out=$(gr service install --socket-activation 2>&1); then ok "install with socket activation succeeds"
else bad "install with socket activation"; sed 's/^/       /' <<<"$out"; fi
expect_ok "launchd finds nothing wrong with the agent" plutil -lint "$PLIST"
expect_is "the agent has launchd listen for the SSH server" "$PORT" /usr/libexec/PlistBuddy -c 'Print :Sockets:ssh:SockServiceName' "$PLIST"
expect_is "and make the control socket" "$SOCKET" /usr/libexec/PlistBuddy -c 'Print :Sockets:control:SockPathName' "$PLIST"
expect_is "for the user alone" 384 /usr/libexec/PlistBuddy -c 'Print :Sockets:control:SockPathMode' "$PLIST"
expect_ok "launchd holds the port" wait_for port_open
expect_ok "the reflector answers on the socket it was handed" wait_for answers
expect_ok "the control socket launchd made is there" test -S "$SOCKET"
expect_is "it is the user's alone" 600 mode_of "$SOCKET"
expect_is "and so is its directory" 700 mode_of "$(dirname "$SOCKET")"
expect_ok "the control API answers on the socket it was handed" wait_for control_answers
expect_ok "the reflector says it serves the control API on that socket" grep -q 'serving the control API on the socket handed down' "$LOG"
expect_fail "the reflector listened on nothing of its own" grep -qi 'in use' "$LOG"
# The sockets are launchd's, so they stay open without the reflector, and a client brings it back.
ACTIVATED=$(agent pid)
expect_ok "launchd signals the reflector to stop" launchctl kill SIGTERM "$TARGET"
expect_ok "the reflector stops" wait_for stopped
expect_ok "the port outlives the reflector" port_open
expect_ok "the control socket's file does too" test -S "$SOCKET"
expect_ok "a client that comes then is answered" wait_for answers
again() { local pid; pid=$(agent pid); [ -n "$pid" ] && [ "$pid" != "$ACTIVATED" ]; }
expect_ok "and it was the client that started the reflector" wait_for again
expect_ok "a second install with socket activation succeeds" gr service install --socket-activation
expect_ok "the reflector answers after it" wait_for answers
expect_ok "and so does the control API" wait_for control_answers

echo "== uninstall after socket activation"
expect_ok "service uninstall succeeds" gr service uninstall
expect_fail "launchd no longer has the agent" installed
expect_fail "nothing listens on the port" port_open
expect_fail "the control socket launchd made is gone" test -e "$SOCKET"
expect_fail "the agent's file is gone" test -e "$PLIST"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" = 0 ]
