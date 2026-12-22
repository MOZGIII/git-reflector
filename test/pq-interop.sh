#!/usr/bin/env bash
# Post-quantum interop with OpenSSH 10.6 or later, both ways: stock ssh and git log in to the
# reflector with ML-DSA keys, and the reflector logs in to a stock sshd with them, from a key file
# and from a stock ssh-agent. Every hop uses
# a post-quantum hybrid key exchange, and sshd, which warns about any other, doesn't warn.
# Needs root, and adds a user `up`: it runs only in the throwaway container
# test/pq-interop-in-docker.sh starts, and refuses to run anywhere else.
#   usage: test/pq-interop.sh path/to/git-reflector
set -euo pipefail
. "$(dirname "$0")/sandbox.sh"
BIN=$(realpath "$1")
W=$(mktemp -d); mkdir -p "$W/reflector"
PASS=0; FAIL=0
ok() { echo "  ok   $*"; PASS=$((PASS+1)); }
bad() { echo "  FAIL $*"; FAIL=$((FAIL+1)); }
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; [ -f "$W/up.pid" ] && kill "$(cat "$W/up.pid")" 2>/dev/null; true; }
trap cleanup EXIT
ssh -V

echo "== the upstream: stock sshd with an ML-DSA host key, and ML-DSA keys for the reflector"
id up >/dev/null 2>&1 || useradd -m -s /usr/bin/git-shell up
passwd -d up >/dev/null
ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$W/up_hostkey"
ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$W/reflector/upstream_key"
ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$W/agent_key"
install -d -o up -m 700 /home/up/.ssh
cat "$W/reflector/upstream_key.pub" "$W/agent_key.pub" > /home/up/.ssh/authorized_keys
chown up /home/up/.ssh/authorized_keys; chmod 600 /home/up/.ssh/authorized_keys
# The SHA-256 fingerprint of the public key in file $1.
fingerprint() { ssh-keygen -l -E sha256 -f "$1" | cut -d' ' -f2; }
KEY_FILE_FP=$(fingerprint "$W/reflector/upstream_key.pub")
AGENT_FP=$(fingerprint "$W/agent_key.pub")
rm -rf /srv/pq; git init -q -b main "$W/seed"
git -C "$W/seed" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for r in repo agent; do
  git init -q --bare -b main "/srv/pq/$r.git"; git -C "$W/seed" push -q "/srv/pq/$r.git" main
done
chown -R up /srv/pq
mkdir -p /run/sshd
cat > "$W/up_sshd" <<EOF
Port 2201
ListenAddress 127.0.0.1
HostKey $W/up_hostkey
PidFile $W/up.pid
AllowUsers up
PasswordAuthentication no
LogLevel VERBOSE
EOF
/usr/sbin/sshd -f "$W/up_sshd" -E "$W/up_sshd.log"

echo "== the host's ssh-agent, holding an ML-DSA key"
eval "$(ssh-agent -s -a "$W/agent.sock")" >/dev/null; PIDS+=("$SSH_AGENT_PID")
ssh-add -q "$W/agent_key"

echo "== the reflector: an ML-DSA host key only, and a client whose key is ML-DSA"
ssh-keygen -q -t mldsa44-ed25519 -N '' -f "$W/client" -C client
cat > "$W/reflector/config.toml" <<EOF
listen = "127.0.0.1:2222"
host_keys = ["ssh_host_mldsa44-ed25519_key"]

[identities]
alice = ["$(cat "$W/client.pub")"]

[upstream_credentials]
key = [{ key_file = "upstream_key" }]
agent = [{ agent = "$AGENT_FP" }]

# A plain git server with repo.git, which git also opens for repo.
[[upstream_paths]]
url = "ssh://up@127.0.0.1:2201/**"
mode = "filesystem"

[hosts."127.0.0.1"]
keys = ["$(cut -d' ' -f1,2 "$W/up_hostkey.pub")"]

[[rewrites]]
path = "/up/*"
url = "ssh://up@127.0.0.1:2201/srv/pq/*"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/pq/agent.git"
allow = "ro"
upstream_credential = "agent"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/pq/*"
allow = "ro"
upstream_credential = "key"
EOF
"$BIN" -c "$W/reflector/config.toml" serve > "$W/reflector.log" 2>&1 & PIDS+=("$!")
for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/2222) 2>/dev/null && break; sleep 0.1; done
"$BIN" -c "$W/reflector/config.toml" host-key "[127.0.0.1]:2222" > "$W/known_hosts"

# Stock settings: nothing here names an algorithm.
SSH="ssh -i $W/client -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/known_hosts -o BatchMode=yes -p 2222"

echo "== ssh to the reflector"
out=$($SSH -v git@127.0.0.1 2>&1 || true)
if grep -q 'hi alice, you are logged in' <<<"$out"; then ok "ssh checks the reflector's ML-DSA host key, and logs in with an ML-DSA key"; else bad "ssh to the reflector"; tail -20 <<<"$out"; fi
if grep -q 'kex: algorithm: mlkem768x25519-sha256' <<<"$out"; then ok "ssh and the reflector agree on ML-KEM"; else bad "key exchange: $(grep -o 'kex: algorithm: [^ ]*' <<<"$out")"; fi
out=$($SSH -o KexAlgorithms=sntrup761x25519-sha512 git@127.0.0.1 2>&1 || true)
if grep -q 'hi alice' <<<"$out"; then ok "the reflector takes sntrup761x25519 from older clients"; else bad "sntrup761x25519"; tail -5 <<<"$out"; fi

echo "== git through the reflector to the upstream"
if out=$(GIT_SSH_COMMAND="$SSH" git ls-remote ssh://git@127.0.0.1:2222/up/repo.git 2>&1) && grep -q refs/heads/main <<<"$out"; then
  ok "git fetches through the reflector"
else
  bad "git through the reflector"; echo "$out"; tail -5 "$W/reflector.log"
fi
if grep -q "Accepted publickey for up .*MLDSA44-ED25519 $KEY_FILE_FP" "$W/up_sshd.log"; then ok "the reflector checks sshd's pinned ML-DSA host key, and logs in with an ML-DSA key file"; else bad "no ML-DSA key-file login in the sshd log"; tail -5 "$W/up_sshd.log"; fi

echo "== the reflector logs in with an ML-DSA key from the ssh-agent"
if "$BIN" -c "$W/reflector/config.toml" agent-keys 2>&1 | grep -q "$AGENT_FP"; then ok "agent-keys lists the agent's ML-DSA key"; else bad "agent-keys doesn't list the ML-DSA key"; fi
if out=$(GIT_SSH_COMMAND="$SSH" git ls-remote ssh://git@127.0.0.1:2222/up/agent.git 2>&1) && grep -q refs/heads/main <<<"$out"; then
  ok "git fetches through the reflector with the agent credential"
else
  bad "git through the reflector with the agent credential"; echo "$out"; tail -5 "$W/reflector.log"
fi
if grep -q "Accepted publickey for up .*MLDSA44-ED25519 $AGENT_FP" "$W/up_sshd.log"; then ok "sshd accepted the agent's ML-DSA key"; else bad "no login with the agent's key in the sshd log"; tail -5 "$W/up_sshd.log"; fi
if grep -qi 'post-quantum' "$W/up_sshd.log"; then bad "sshd warns about the reflector's key exchange"; grep -i 'post-quantum' "$W/up_sshd.log"; else ok "sshd doesn't warn about the reflector's key exchange"; fi

echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ] || { echo "--- reflector log"; tail -30 "$W/reflector.log"; exit 1; }
