#!/usr/bin/env bash
# End-to-end test: stock git + OpenSSH clients -> git-reflector -> an OpenSSH "upstream"
# (sshd on 127.0.0.1:2201, user "up" with git-shell), authenticated through a real ssh-agent.
# Needs root, openssh-server and git, and adds a user "up": it runs only in the throwaway Debian
# container test/e2e-in-docker.sh starts, and refuses to run anywhere else.
#   usage: test/e2e.sh [path/to/git-reflector]
set -euo pipefail
. "$(dirname "$0")/sandbox.sh"
unset GIT_CONFIG_COUNT   # drops the URL rewrites some environments inject

HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$HERE/target/debug/git-reflector}
W=$(mktemp -d /tmp/git-reflector-e2e.XXXX); chmod 755 "$W"
PASS=0; FAIL=0
ok()  { echo "  ok   $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL $*"; FAIL=$((FAIL+1)); }
# Expects "$@" to fail with the generic upstream error, and the reflector's log to give the reason
# $2: the client is told nothing about the upstream beyond that it couldn't be reached.
expect_upstream_refused() { local d=$1 reason=$2 before; shift 2; before=$(wc -l < "$W/reflector.log")
  if out=$("$@" 2>&1); then bad "$d (unexpectedly succeeded)"
  elif ! grep -q "couldn't reach the upstream repository" <<<"$out"; then bad "$d (wrong error)"; sed 's/^/       /' <<<"$out"
  elif grep -q "$reason" <<<"$out"; then bad "$d (the client saw the reason)"
  elif tail -n +"$((before + 1))" "$W/reflector.log" | grep -q -- "$reason"; then ok "$d"
  else bad "$d (no reason in the log)"; tail -5 "$W/reflector.log"; fi; }
expect_ok()   { local d=$1; shift; if out=$("$@" 2>&1); then ok "$d"; else bad "$d"; sed 's/^/       /' <<<"$out"; fi; }
expect_deny() { local d=$1 pat=$2; shift 2; if out=$("$@" 2>&1); then bad "$d (unexpectedly succeeded)"; elif grep -q -- "$pat" <<<"$out"; then ok "$d"; else bad "$d (wrong error)"; sed 's/^/       /' <<<"$out"; fi; }

PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; [ -f "$W/up.pid" ] && kill "$(cat "$W/up.pid")" 2>/dev/null; true; }
trap cleanup EXIT

# ---------------------------------------------------------------- fake upstream
mkdir -p /run/sshd
id up >/dev/null 2>&1 || useradd -m -s /usr/bin/git-shell up
passwd -d up >/dev/null
ssh-keygen -q -t ed25519 -N '' -f "$W/up_hostkey"
ssh-keygen -q -t ed25519 -N '' -f "$W/host_key_in_agent" -C "host-key-in-agent"
ssh-keygen -q -t ed25519 -N '' -f "$W/other_agent_key"   -C "other-agent-key"
ssh-keygen -q -t ed25519 -N '' -f "$W/deploy"            -C "deploy-key"
install -d -o up -m 700 /home/up/.ssh
{ cat "$W/host_key_in_agent.pub"; echo "restrict $(cat "$W/deploy.pub")"; } > /home/up/.ssh/authorized_keys
chown up /home/up/.ssh/authorized_keys

rm -rf /srv/git; seed=$W/seed
git init -q -b main "$seed"; git -C "$seed" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for r in myorg/backend myorg/docs otherorg/secret; do
  git init -q --bare -b main "/srv/git/$r.git"
  git -C "$seed" -c push.negotiate=false push -q "/srv/git/$r.git" main
done
# backend asks for signed pushes, and keeps the certificate of the last one.
git -C /srv/git/myorg/backend.git config receive.certNonceSeed e2e
printf '%s\n' '#!/bin/sh' \
  '[ -z "$GIT_PUSH_CERT" ] || git cat-file blob "$GIT_PUSH_CERT" > "$GIT_DIR/last-push-cert"' \
  > /srv/git/myorg/backend.git/hooks/pre-receive
chmod 755 /srv/git/myorg/backend.git/hooks/pre-receive
chown -R up /srv/git
cat > "$W/up_sshd" <<EOF
Port 2201
ListenAddress 127.0.0.1
HostKey $W/up_hostkey
PidFile $W/up.pid
AllowUsers up
PasswordAuthentication no
AcceptEnv GIT_PROTOCOL
LogLevel ERROR
EOF
/usr/sbin/sshd -f "$W/up_sshd"

# ---------------------------------------------------------------- the host's ssh-agent
eval "$(ssh-agent -s -a "$W/agent.sock")" >/dev/null; PIDS+=("$SSH_AGENT_PID")
ssh-add -q "$W/other_agent_key" "$W/host_key_in_agent"
FP=$(ssh-keygen -lf "$W/host_key_in_agent.pub" | awk '{print $2}')
FP_OTHER=$(ssh-keygen -lf "$W/other_agent_key.pub" | awk '{print $2}')

# ---------------------------------------------------------------- reflector
for n in alice bob rogue; do ssh-keygen -q -t ed25519 -N '' -f "$W/$n" -C "$n"; done
mkdir -p "$W/reflector"
echo "[127.0.0.1]:2201 $(cut -d' ' -f1,2 "$W/up_hostkey.pub")" > "$W/reflector/known_hosts"
cat > "$W/reflector/config.toml" <<EOF
listen = "127.0.0.1:2222"
audit_log = "audit.jsonl"
known_hosts = "known_hosts"
agent = "$W/agent.sock"

[identities]
alice = ["$(cat "$W/alice.pub")"]
bob = ["$(cat "$W/bob.pub")"]

# The test upstream is a plain git server: a file system, with only backend.git, which git
# also opens for backend.
[[upstream_paths]]
url = "ssh://up@127.0.0.1:2201/**"
mode = "filesystem"

[[upstream_paths]]
url = "git@github.com:**"
mode = "forge"

# Its host key is pinned here for one of the checks below.
[hosts."127.0.0.1"]

[upstream_credentials]
host-agent  = [{ agent = "$FP" }]
wrong-agent = [{ agent = "$FP_OTHER" }]
any-agent   = [{ agent = "*" }]
fallback    = [{ agent = "$FP_OTHER" }, { key_file = "$W/deploy" }]

[[rewrites]]
path = "/up/*"
url = "ssh://up@127.0.0.1:2201/srv/git/*"

[[rewrites]]
path = "/backend"
url = "ssh://up@127.0.0.1:2201/srv/git/myorg/backend.git"

[[rewrites]]
path = "/github/*"
url = "git@github.com:*"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/git/myorg/backend"
push = [{ refs = ["refs/heads/agent/*"], delete = false }]
upstream_credential = "host-agent"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/git/myorg/*"
upstream_credential = "any-agent"

[[repositories]]
identities = ["bob"]
url = "ssh://up@127.0.0.1:2201/srv/git/myorg/docs"
push = true
upstream_credential = "fallback"

[[repositories]]
identities = ["bob"]
url = "ssh://up@127.0.0.1:2201/srv/git/otherorg/secret"
upstream_credential = "wrong-agent"

[[repositories]]
identities = ["bob"]
url = "git@github.com:torvalds/linux"
upstream_credential = "host-agent"
EOF
"$BIN" -c "$W/reflector/config.toml" validate

echo "== The check-policy command says what the policy decides =="
check() { "$BIN" -c "$W/reflector/config.toml" check-policy "$@"; }
expect_ok   "check-policy: alice may fetch"                          check alice /up/myorg/backend read
expect_ok   "check-policy: alice may push"                           check alice /up/myorg/backend write
expect_ok   "check-policy: alice may push to a ref of hers"          check alice /up/myorg/backend write --ref refs/heads/agent/x
expect_ok   "check-policy: and create it"                            check alice /up/myorg/backend write --ref refs/heads/agent/x --change create
expect_ok   "check-policy: and move it"                              check alice /up/myorg/backend write --ref refs/heads/agent/x --change update
expect_deny "check-policy: and not delete it" "deleting refs/heads/agent/x is not allowed"       check alice /up/myorg/backend write --ref refs/heads/agent/x --change delete
expect_deny "check-policy: alice may not push to main" "refs/heads/main" check alice /up/myorg/backend write --ref refs/heads/main
expect_deny "check-policy: alice may not push to the docs" "read-only access" check alice /up/myorg/docs write
expect_ok   "check-policy: bob may delete a ref of the docs"         check bob /up/myorg/docs write --ref refs/heads/main --change delete
expect_deny "check-policy: bob may not read the backend" "no access rule allows bob" check bob /up/myorg/backend read
expect_deny "check-policy: a change is of a ref" "ref"               check alice /up/myorg/backend write --change delete

env -u SSH_AUTH_SOCK "$BIN" -c "$W/reflector/config.toml" serve > "$W/reflector.log" 2>&1 &
REFLECTOR=$!; PIDS+=("$REFLECTOR")
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/2222) 2>/dev/null && break; sleep 0.1; done
# How many times the reflector has logged the outcome of a reload.
reloads() { grep -c 'reloaded the configuration\|keeping the one in use' "$W/reflector.log" || true; }
# Waits for the reflector to reload after a change to its files, which it notices on its own;
# called right after the change, well inside the time the reflector lets changes settle.
reload() { local before; before=$(reloads)
  for _ in $(seq 50); do [ "$(reloads)" -gt "$before" ] && return; sleep 0.1; done; echo "  (the reload wasn't logged)"; }
"$BIN" -c "$W/reflector/config.toml" host-key "[127.0.0.1]:2222" > "$W/client_known_hosts"

# ---------------------------------------------------------------- the client side: stock git + ssh
GW=ssh://git@127.0.0.1:2222
client() { local n=$1; shift
  HOME=$W/home-$n SSH_AUTH_SOCK= GIT_SSH_COMMAND="ssh -i $W/$n -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/client_known_hosts -o BatchMode=yes" \
  git -c user.name=client -c user.email=client@example.com -c commit.gpgsign=false -c init.defaultBranch=main "$@"; }
client_ssh() { local n=$1; shift; ssh -i "$W/$n" -o IdentitiesOnly=yes -o UserKnownHostsFile="$W/client_known_hosts" -o BatchMode=yes -p 2222 git@127.0.0.1 "$@"; }
mkdir -p "$W"/home-{alice,bob,rogue}

echo "== read"
expect_ok   "alice clones (agent key by fingerprint)"            client alice clone -q $GW/up/myorg/backend.git "$W/c1"
expect_ok   "alice clones with protocol v2 (any agent key)"      client alice -c protocol.version=2 clone -q $GW/up/myorg/docs "$W/c2"
expect_ok   "alice clones with protocol v0"                      client alice -c protocol.version=0 clone -q $GW/up/myorg/docs "$W/c2b"
expect_ok   "alice fetches through a single-repo rewrite"        client alice ls-remote $GW/backend
expect_ok   "alice shallow clone"                                client alice clone -q --depth 1 $GW/up/myorg/backend "$W/c1s"
expect_deny "alice cannot read a repo without access"   "no access rule allows alice"  client alice ls-remote $GW/up/otherorg/secret
expect_deny "bob cannot read alice's repo"              "no access rule allows bob"  client bob ls-remote $GW/up/myorg/backend
# Nothing is said of how this upstream treats paths, so another case is the same repository to
# the rules: it goes by the rule for it, and it is the upstream that knows no such path.
expect_deny "a path in another case goes by its repository's rule" "does not appear to be a git repository" client alice ls-remote $GW/up/MyOrg/backend
expect_deny "and gets nobody past that rule" "no access rule allows bob"  client bob ls-remote $GW/up/MyOrg/Backend.GIT
expect_deny "path without a rewrite is refused"       "not a known repository path" client alice ls-remote $GW/elsewhere/a/b
expect_deny "unknown key is refused by SSH"           "Permission denied"          client rogue ls-remote $GW/up/myorg/backend
expect_upstream_refused "wrong agent key is rejected upstream"    "rejected the SSH agent key" client bob ls-remote $GW/up/otherorg/secret
echo "[127.0.0.1]:2201 $(cut -d' ' -f1,2 "$W/alice.pub")" > "$W/reflector/known_hosts"   # wrong key for the upstream
reload
expect_upstream_refused "untrusted upstream host key is refused"  "host key"            client alice ls-remote $GW/backend
echo "[127.0.0.1]:2201 $(cut -d' ' -f1,2 "$W/up_hostkey.pub")" > "$W/reflector/known_hosts"
reload
cp "$W/reflector/config.toml" "$W/reflector/config.toml.orig"
# A key pinned under [hosts] decides on its own: known_hosts no longer counts for the host.
pin() { cp "$W/reflector/config.toml.orig" "$W/reflector/config.toml"
  sed -i "/^\[hosts.\"127.0.0.1\"\]/a keys = [\"$(cut -d' ' -f1,2 "$1")\"]" "$W/reflector/config.toml"; reload; }
pin "$W/up_hostkey.pub"
expect_ok   "a pinned upstream host key is trusted"            client alice ls-remote $GW/backend
pin "$W/alice.pub"
expect_upstream_refused "a host key other than the pinned one is refused" "not one pinned" client alice ls-remote $GW/backend
cp "$W/reflector/config.toml.orig" "$W/reflector/config.toml"; reload

echo "== client git config"
"$BIN" -c "$W/reflector/config.toml" client-git-config > "$W/client.sh"
HOME=$W/home-alice sh "$W/client.sh"
# alice's key can't log in upstream, so only the reflector can answer for the upstream URL.
expect_ok   "an upstream URL goes through the reflector"      client alice ls-remote ssh://up@127.0.0.1:2201/srv/git/myorg/backend.git
rm -f "$W/home-alice/.gitconfig"

echo "== write"
client alice -C "$W/c1" commit -q --allow-empty -m "agent work"
expect_ok   "alice pushes to refs/heads/agent/x"                 client alice -C "$W/c1" push -q origin HEAD:refs/heads/agent/x
if git -c safe.directory="*" -C /srv/git/myorg/backend.git rev-parse -q --verify refs/heads/agent/x >/dev/null; then ok "push landed upstream"; else bad "push did not land upstream"; fi
expect_deny "alice cannot push to main"            "refs/heads/main is not allowed"  client alice -C "$W/c1" push origin HEAD:main
expect_deny "alice cannot delete a ref"            "deleting refs/heads/agent/x"     client alice -C "$W/c1" push origin :agent/x
expect_deny "mixed push is refused as a whole"   "refs/heads/main is not allowed"  client alice -C "$W/c1" push origin HEAD:agent/y HEAD:main
if git -c safe.directory="*" -C /srv/git/myorg/backend.git rev-parse -q --verify refs/heads/agent/y >/dev/null; then bad "refused push partly landed"; else ok "refused push left upstream untouched"; fi
expect_deny "alice cannot push to a read-only repo" "read-only access"               client alice -C "$W/c2" push origin HEAD:refs/heads/agent/z
client bob clone -q $GW/up/myorg/docs "$W/c3"; client bob -C "$W/c3" commit -q --allow-empty -m docs
expect_ok   "bob pushes to main, falling back to a key file"   client bob -C "$W/c3" push -q origin HEAD:main
expect_ok   "bob creates and deletes a branch"                 bash -c "$(declare -f client); W=$W; client bob -C $W/c3 push -q origin HEAD:tmp && client bob -C $W/c3 push -q origin :tmp"
expect_ok   "nothing-to-push is fine"                          client alice -C "$W/c1" push -q origin HEAD:refs/heads/agent/x

echo "== a client that leaves mid-request"
# The client reads the ref advertisement and then disappears; the relay ends the request instead
# of keeping the upstream session open for it.
mkfifo "$W/leave.in"
entries=$(wc -l < "$W/reflector/audit.jsonl")
client_ssh alice "git-upload-pack '/up/myorg/backend'" < "$W/leave.in" > "$W/leave.out" 2>&1 &
LEAVER=$!; exec 7> "$W/leave.in"
for _ in $(seq 50); do [ -s "$W/leave.out" ] && break; sleep 0.1; done
# SIGKILL, so ssh says no goodbye: to the reflector the connection just ends, as when the
# network drops.
kill -KILL "$LEAVER"; wait "$LEAVER" 2>/dev/null || true; exec 7>&-
for _ in $(seq 50); do [ "$(wc -l < "$W/reflector/audit.jsonl")" -gt "$entries" ] && break; sleep 0.1; done
if [ "$(wc -l < "$W/reflector/audit.jsonl")" -gt "$entries" ]; then ok "the relay ends a request whose client left"; else bad "the relay kept a request whose client left"; fi

echo "== signed push"
ssh-keygen -q -t ed25519 -N '' -f "$W/signer" -C "signer"
signed() { client alice -C "$W/c1" -c gpg.format=ssh -c user.signingkey="$W/signer" push -q --signed "$@"; }
client alice -C "$W/c1" commit -q --allow-empty -m "signed work"
expect_ok   "a signed push to an allowed ref goes through"          signed origin HEAD:refs/heads/agent/signed
if grep -q 'refs/heads/agent/signed' /srv/git/myorg/backend.git/last-push-cert 2>/dev/null; then ok "the upstream got the push certificate"; else bad "the upstream got no push certificate"; fi
expect_deny "a signed push to a refused ref is refused" "refs/heads/main is not allowed" signed origin HEAD:main

echo "== abuse"
expect_deny "no shell"                   "no shell access"              client_ssh alice
expect_deny "no arbitrary commands"      "only git fetch"               client_ssh alice "cat /etc/passwd"
expect_deny "no path traversal"          "invalid"                      client_ssh alice "git-upload-pack '/up/../../etc/x'"
expect_deny "no option injection"        "invalid"                      client_ssh alice "git-upload-pack '/up/--upload-pack=touch /tmp/pwn'"
expect_deny "no quote injection"         "invalid"                      client_ssh alice "git-upload-pack '/up/a/b'\\''; id'"
expect_deny "no port forwarding"         "prohibited\|failed"           ssh -i "$W/alice" -o IdentitiesOnly=yes -o UserKnownHostsFile="$W/client_known_hosts" -o BatchMode=yes -W 127.0.0.1:2201 -p 2222 git@127.0.0.1
expect_deny "no sftp"                    "subsystem request failed\|Connection closed" bash -c "echo ls | sftp -b - -i $W/alice -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/client_known_hosts -o BatchMode=yes -P 2222 git@127.0.0.1"

echo "== post-quantum key exchange only"
cp "$W/reflector/config.toml" "$W/reflector/config.toml.mixed"
sed -i '0,/^listen = /s//key_exchange = "post-quantum-only"\nlisten = /' "$W/reflector/config.toml"; reload
expect_ok   "stock ssh still gets in, and the reflector still reaches the upstream" client alice ls-remote $GW/up/myorg/backend
expect_deny "a client without a post-quantum key exchange is turned away" "no matching key exchange" \
  client_ssh alice -o KexAlgorithms=curve25519-sha256
cp "$W/reflector/config.toml.mixed" "$W/reflector/config.toml"; reload
expect_deny "with post-quantum first, it gets in again" "no shell access" client_ssh alice -o KexAlgorithms=curve25519-sha256

echo "== config reload"
before=$(reloads); kill -HUP "$REFLECTOR"
for _ in $(seq 50); do [ "$(reloads)" -gt "$before" ] && break; sleep 0.1; done
if [ "$(reloads)" -gt "$before" ]; then ok "SIGHUP reloads the configuration"; else bad "SIGHUP didn't reload the configuration"; fi
cp "$W/reflector/config.toml" "$W/reflector/config.toml.good"
echo "this is not toml" >> "$W/reflector/config.toml"; reload
if grep -q 'keeping the one in use' "$W/reflector.log"; then ok "a broken configuration is reported"; else bad "a broken configuration wasn't reported"; fi
expect_ok   "the configuration in use stays after a failed reload" client bob ls-remote $GW/up/myorg/docs
cp "$W/reflector/config.toml.good" "$W/reflector/config.toml"
sed -i 's/^bob = .*/bob = []/' "$W/reflector/config.toml"; reload
expect_deny "a removed key stops working once the file changes" "Permission denied" client bob ls-remote $GW/up/myorg/docs

echo "== shutdown"
# A second reflector, so the first one's audit log stays as the checks below expect.
"$BIN" -c "$W/reflector/config.toml" host-key "[127.0.0.1]:2223" >> "$W/client_known_hosts"
start_second() {
  "$BIN" -c "$W/reflector/config.toml" serve --listen 127.0.0.1:2223 > "$W/second.log" 2>&1 &
  SECOND=$!; PIDS+=("$SECOND")
  for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/2223) 2>/dev/null && break; sleep 0.1; done
}
# Runs a fetch that stays open for $1 seconds, on port $2 (2223 by default) as $3 (alice by
# default): upload-pack waits for the client's wants until its stdin closes.
hold_fetch() {
  local secs=$1 port=${2:-2223} who=${3:-alice} repo=/up/myorg/backend.git
  [ "$who" = bob ] && repo=/up/myorg/docs
  rm -f "$W/held-$who.out"
  { sleep "$secs"; } | ssh -i "$W/$who" -o IdentitiesOnly=yes -o UserKnownHostsFile="$W/client_known_hosts" \
    -o BatchMode=yes -p "$port" git@127.0.0.1 "git-upload-pack '$repo'" > "$W/held-$who.out" 2> "$W/held.err" &
  HELD=$!
  # The transfer is under way once the upstream's ref advertisement has come through.
  for _ in $(seq 100); do grep -q 'refs/heads/main' "$W/held-$who.out" 2>/dev/null && break; sleep 0.1; done
  cp "$W/held-$who.out" "$W/held.out" 2>/dev/null || true
}
exits_within() { for _ in $(seq $(($2 * 10))); do kill -0 "$1" 2>/dev/null || { wait "$1" 2>/dev/null; return 0; }; sleep 0.1; done; return 1; }

start_second; hold_fetch 4
kill -TERM "$SECOND"; sleep 1
if kill -0 "$SECOND" 2>/dev/null; then ok "a stop waits for the transfer in progress"; else bad "the reflector stopped mid-transfer"; fi
if (echo > /dev/tcp/127.0.0.1/2223) 2>/dev/null; then bad "a stopping reflector still takes connections"; else ok "a stopping reflector takes no new connections"; fi
wait "$HELD" || true
if exits_within "$SECOND" 10; then ok "the reflector stops once the transfer is done"; else bad "the reflector didn't stop after the transfer"; fi
if grep -q 'refs/heads/main' "$W/held-alice.out"; then ok "the transfer finished unharmed"; else bad "the transfer was cut short"; cat "$W/held.err"; fi

start_second
ssh -N -i "$W/alice" -o IdentitiesOnly=yes -o UserKnownHostsFile="$W/client_known_hosts" -o BatchMode=yes \
  -p 2223 git@127.0.0.1 2> "$W/idle.err" & IDLE=$!
sleep 1
kill -TERM "$SECOND"
if exits_within "$SECOND" 5; then ok "an idle connection doesn't hold a stop up"; else bad "an idle connection held the stop up"; fi
if exits_within "$IDLE" 5 && grep -q "shutting down" "$W/idle.err"; then ok "the idle client is disconnected with a reason"; else bad "the idle client wasn't disconnected"; cat "$W/idle.err"; fi

start_second; hold_fetch 60
kill -TERM "$SECOND"; sleep 0.5; kill -TERM "$SECOND"
if exits_within "$SECOND" 5; then ok "a second stop cuts the transfer off"; else bad "the reflector didn't stop on a second signal"; fi
wait "$HELD" || true
if grep -q "cut off" "$W/held.err"; then ok "the client is told why"; else bad "the client wasn't told"; sed 's/^/       /' "$W/held.err" "$W/second.log"; fi

echo "== limits"
cp "$W/reflector/config.toml.orig" "$W/reflector/limits.toml"
sed -i '0,/^listen = /s//metrics_listen = "127.0.0.1:9464"\ncontrol_socket = "control.sock"\nlisten = /' "$W/reflector/limits.toml"
printf '\n[limits]\nconnections = 2\nconnections_per_identity = 1\nlogin_timeout_seconds = 2\n' >> "$W/reflector/limits.toml"
# What bob asks of backend is to be confirmed through the control API.
printf '\n[[repositories]]\nidentities = ["bob"]\nurl = "ssh://up@127.0.0.1:2201/srv/git/myorg/backend"\nupstream_credential = "fallback"\nconfirm = true\n' >> "$W/reflector/limits.toml"
"$BIN" -c "$W/reflector/config.toml" host-key "[127.0.0.1]:2224" >> "$W/client_known_hosts"
"$BIN" -c "$W/reflector/limits.toml" serve --listen 127.0.0.1:2224 > "$W/limits.log" 2>&1 &
LIMITED=$!; PIDS+=("$LIMITED")
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/2224) 2>/dev/null && break; sleep 0.1; done
lsr() { ssh -i "$W/$1" -o IdentitiesOnly=yes -o UserKnownHostsFile="$W/client_known_hosts" -o BatchMode=yes \
  -p 2224 git@127.0.0.1 "git-upload-pack '$2'" < /dev/null; }

# Connects without ever sending an SSH banner, and reports how long until the reflector hangs up.
START=$(date +%s)
timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2224; cat <&3 >/dev/null' || true
if [ $(($(date +%s) - START)) -le 5 ]; then ok "a client that doesn't log in is cut off"; else bad "a silent client kept its connection"; fi

hold_fetch 6 2224 alice
expect_deny "an identity can't exceed its connections" "Permission denied" lsr alice /up/myorg/backend.git
hold_fetch 6 2224 bob
# Two connections are open, so the third is closed before the SSH banner.
if timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2224; head -c 3 <&3' | grep -q SSH; then
  bad "a connection over the limit was served"
else
  ok "connections over the limit are closed"
fi
sleep 6
# A bare upload-pack with no request fails once it has advertised its refs; the advertisement
# is what shows the connection was served.
FREED=$(lsr alice /up/myorg/backend.git 2>/dev/null || true)
if grep -q refs/heads/main <<<"$FREED"; then ok "slots are freed when connections end"; else bad "a freed slot was still taken"; sed 's/^/       /' "$W/limits.log"; fi

echo "== metrics"
# The response to a GET of $1 from the metrics listener, headers and all.
metrics_get() { timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9464
  printf "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" "$1" >&3; cat <&3' _ "$1" | tr -d '\r'; }
M=$(metrics_get /metrics || true)
# The value of the series $1, or nothing if it isn't there.
metric() { grep -F -- "$1 " <<<"$M" | head -1 | awk '{print $NF}' || true; }
at_least_one() { local d=$1 v; v=$(metric "$2"); if [ -n "$v" ] && [ "${v%.*}" -ge 1 ]; then ok "$d"; else bad "$d (got: ${v:-nothing})"; sed 's/^/       /' <<<"$M" | head -60; fi; }
if head -1 <<<"$M" | grep -q '^HTTP/1.1 200' && grep -q '^content-type: text/plain; version=0.0.4' <<<"$M"; then
  ok "the metrics are served as Prometheus text"
else bad "the metrics page"; head -5 <<<"$M"; fi
at_least_one "a fetch that went through is counted" 'git_reflector_requests_total{service="git-upload-pack",decision="allow",identity="alice"}'
at_least_one "the connection over the limit is counted" 'git_reflector_connections_total{result="refused"}'
at_least_one "the login over the identity's limit is counted" 'git_reflector_logins_total{result="identity_over_limit"}'
at_least_one "the client that never logged in is counted" 'git_reflector_logins_total{result="timed_out"}'
at_least_one "bytes relayed to the client are counted" 'git_reflector_relayed_bytes_total{direction="to_client"}'
if grep -q '^git_reflector_build_info{version="[0-9][^"]*"} 1$' <<<"$M"; then ok "the build is named"; else bad "no build info"; fi
if metrics_get /other | head -1 | grep -q '^HTTP/1.1 404'; then ok "nothing else is served there"; else bad "another path was served"; fi

echo "== control"
control() { "$BIN" -c "$W/reflector/limits.toml" control "$@"; }
SOCKET=$W/reflector/control.sock
if [ -S "$SOCKET" ] && [ "$(stat -c %a "$SOCKET")" = 600 ]; then ok "the control socket is the user's alone"; else bad "the control socket"; ls -l "$SOCKET"; fi
STATE=$(control state 2>&1 || true)
if grep -q '^{"type":"snapshot",' <<<"$STATE" && grep -q '"transfers":{}' <<<"$STATE"; then ok "the state has no transfer at rest"; else bad "the state at rest"; echo "       $STATE"; fi
control follow > "$W/follow.out" 2>&1 &
FOLLOW=$!; PIDS+=("$FOLLOW")
hold_fetch 30 2224 alice
STATE=$(control state 2>&1 || true)
TRANSFER=$(sed -n 's/.*"transfers":{"\([0-9]*\)":.*/\1/p' <<<"$STATE")
if [ -n "$TRANSFER" ] && grep -q '"identity":"alice"' <<<"$STATE" && grep -q '"service":"git-upload-pack"' <<<"$STATE" && grep -q '"repository":"[^"]*myorg/backend' <<<"$STATE"; then
  ok "a fetch in progress is in the state"
else bad "the fetch isn't in the state"; echo "       $STATE"; fi
START=$(date +%s)
expect_ok "the transfer is terminated by its name" control terminate "$TRANSFER"
# The client is told at once; its process stays for as long as the sleep that feeds it does.
for _ in $(seq 50); do grep -q "the request was terminated" "$W/held.err" && break; sleep 0.1; done
TOOK=$(($(date +%s) - START))
if grep -q "the request was terminated" "$W/held.err" && [ "$TOOK" -le 3 ]; then
  ok "the client is cut off and told so (${TOOK}s)"
else bad "the terminated fetch (${TOOK}s)"; cat "$W/held.err"; fi
for _ in $(seq 50); do control state 2>/dev/null | grep -q '"transfers":{}' && break; sleep 0.1; done
expect_ok "the state loses the transfer" bash -c "'$BIN' -c '$W/reflector/limits.toml' control state | grep -q '\"transfers\":{}'"
# A key that belongs to no identity is turned away, and is in the state for someone to decide.
ssh-keygen -q -t ed25519 -N '' -f "$W/stranger" -C "stranger"
expect_deny "a key that belongs to no identity is turned away" "Permission denied" lsr stranger /up/myorg/backend.git
STATE=$(control state 2>&1 || true)
if grep -q "\"unknown_keys\":{\"1\":{\"key\":\"$(cut -d' ' -f1,2 "$W/stranger.pub")\"" <<<"$STATE" && grep -q '"last_user":"git"' <<<"$STATE"; then
  ok "the key it offered is in the state"
else bad "the unknown key isn't in the state"; echo "       $STATE"; fi
# The description in the repository, for clients that aren't built from this code, is the one
# this binary serves, whatever order the two have their keys in.
PUBLISHED=$(dirname "$0")/../api/control.openapi.json
if diff <(control openapi | jq -S .) <(jq -S . "$PUBLISHED") > "$W/openapi.diff" 2>&1; then
  ok "the published API description is the one the reflector serves"
else bad "the published API description differs from what the reflector serves"; head -20 "$W/openapi.diff" | sed 's/^/       /'; fi
if control metrics 2>/dev/null | grep -q '^git_reflector_requests_total{service="git-upload-pack",decision="allow",identity="alice"} [1-9]'; then
  ok "the metrics are on the control socket too"
else bad "the metrics over the control API"; fi
UNKNOWN=$(control state 2>/dev/null | sed -n 's/.*"unknown_keys":{"\([0-9]*\)":.*/\1/p')
expect_ok "an unknown key is dismissed" control forget-key "$UNKNOWN"
expect_ok "and is in the state no more" bash -c "'$BIN' -c '$W/reflector/limits.toml' control state | grep -q '\"unknown_keys\":{}'"
# Offered again, it is kept again; and once the file gives it to an identity, it is unknown no more.
expect_deny "the key is turned away again" "Permission denied" lsr stranger /up/myorg/backend.git
expect_ok "and is in the state again" bash -c "'$BIN' -c '$W/reflector/limits.toml' control state | grep -q '\"last_user\":\"git\"'"
expect_ok "the key is added to an identity in the configuration file" "$BIN" -c "$W/reflector/limits.toml" identities add guest "$W/stranger.pub"
guest_known() { local state; state=$(control state 2>/dev/null) && grep -q '"unknown_keys":{}' <<<"$state" && grep -q '"guest":\["ssh-ed25519 ' <<<"$state"; }
for _ in $(seq 100); do guest_known && break; sleep 0.1; done
if guest_known; then ok "the reflector reads the file again: the key is the guest's in the settings, and unknown no more"
else bad "the settings with the guest"; control state || true; fi
# The API shows the settings and changes none.
expect_deny "there is no command that changes the settings" "unrecognized subcommand" control reset
expect_deny "a transfer that isn't there can't be terminated" "there is no transfer 999" control terminate 999
if grep -q '"reason":"the request was terminated"' "$W/reflector/audit.jsonl"; then ok "the audit log records the termination"; else bad "no termination in the audit log"; fi
for _ in $(seq 50); do grep -q '"type":"transfer_ended"' "$W/follow.out" && break; sleep 0.1; done
if head -1 "$W/follow.out" | grep -q '^{"type":"snapshot",' && grep -q '"type":"transfer_started"' "$W/follow.out" \
  && grep '"type":"transfer_ended"' "$W/follow.out" | grep -q '"ending":{"outcome":"terminated"}'; then
  ok "a follower saw the snapshot, the start and the terminated end"
else bad "the followed stream"; sed 's/^/       /' "$W/follow.out"; fi
# A request that is to be confirmed: refused while nobody answers prompts, and then asked.
expect_deny "a request to be confirmed is refused with nobody to ask" "nobody is there to ask" lsr bob /up/myorg/backend.git
# Started without the helper, so that its process is the one a signal reaches.
"$BIN" -c "$W/reflector/limits.toml" control follow --prompts > "$W/answering.out" 2>&1 &
ANSWERING=$!; PIDS+=("$ANSWERING")
for _ in $(seq 50); do grep -q '"type":"snapshot"' "$W/answering.out" 2>/dev/null && break; sleep 0.1; done
# Runs bob's fetch in the background and answers its prompt with $1.
confirmed_fetch() {
  lsr bob /up/myorg/backend.git > "$W/confirmed.out" 2> "$W/confirmed.err" &
  local fetch=$! prompt=
  for _ in $(seq 50); do
    prompt=$(control state 2>/dev/null | sed -n 's/.*"prompts":{"\([0-9]*\)":.*/\1/p')
    [ -n "$prompt" ] && break; sleep 0.1
  done
  [ -n "$prompt" ] && control answer "$prompt" "$1"
  wait "$fetch" 2>/dev/null || true
  [ -n "$prompt" ]
}
if confirmed_fetch allow && grep -q refs/heads/main "$W/confirmed.out"; then ok "a request that is allowed when asked goes ahead"
else bad "the allowed request"; cat "$W/confirmed.err"; fi
if confirmed_fetch deny && grep -q "was denied" "$W/confirmed.err" && ! grep -q refs/heads/main "$W/confirmed.out"; then ok "a request that is denied when asked is refused"
else bad "the denied request"; cat "$W/confirmed.err"; fi
if grep -q '"type":"prompt_opened"' "$W/answering.out" && grep -q '"outcome":"allowed"' "$W/answering.out" && grep -q '"outcome":"denied"' "$W/answering.out"; then
  ok "a follower saw the prompts open and close"
else bad "the prompts on the stream"; sed 's/^/       /' "$W/answering.out"; fi
# A client that answers prompts and has stalled: its stream stays open, and it takes nothing in.
kill -STOP "$ANSWERING"
STALLED_AT=$(date +%s)
expect_deny "a request to be confirmed is refused when the client that answers has stalled" "nobody is there to ask" lsr bob /up/myorg/backend.git
WAITED=$(( $(date +%s) - STALLED_AT ))
if [ "$WAITED" -ge 4 ] && [ "$WAITED" -lt 20 ]; then ok "it waits for the client's word and not for the minute an answer gets (${WAITED}s)"
else bad "the request waited ${WAITED}s for a stalled client"; fi
kill -CONT "$ANSWERING"
if confirmed_fetch allow && grep -q refs/heads/main "$W/confirmed.out"; then ok "the client answers again once it is back"
else bad "the request after the client came back"; cat "$W/confirmed.err"; fi
kill -TERM "$LIMITED"; exits_within "$LIMITED" 10 || true
if exits_within "$FOLLOW" 5; then ok "the followed stream ends with the reflector"; else bad "the follower outlived the reflector"; fi
if [ -e "$SOCKET" ]; then bad "the control socket outlived the reflector"; else ok "the control socket is removed"; fi
GONE=$("$BIN" -c "$W/reflector/limits.toml" control state 2>&1 || true)
if grep -q "is the reflector running" <<<"$GONE"; then ok "a reflector that isn't running is said to be so"; else bad "the error without a reflector"; echo "       $GONE"; fi
if (echo > /dev/tcp/127.0.0.1/9464) 2>/dev/null; then bad "the metrics listener outlived the reflector"; else ok "the metrics listener stops with the reflector"; fi

echo "== audit"
A=$W/reflector/audit.jsonl
if grep -q '"decision":"deny"' "$A" && grep -q '"refs":\["refs/heads/agent/x"\]' "$A" && grep -q '"upstream_credential":"fallback","upstream_credential_index":1' "$A"; then
  ok "audit log has allows, denies, refs and credentials ($(wc -l < "$A") entries)"
else bad "audit log incomplete"; cat "$A"; fi
# bob's rule for docs allows any ref, and the refs he pushed are recorded all the same.
if grep '"identity":"bob"' "$A" | grep -q '"refs":\["refs/heads/tmp"\]'; then
  ok "a push to a rule without ref limits records its refs too"
else bad "the unrestricted push's refs aren't in the audit log"; grep '"identity":"bob"' "$A"; fi

echo; echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ] || { echo "--- reflector log"; tail -30 "$W/reflector.log"; exit 1; }
