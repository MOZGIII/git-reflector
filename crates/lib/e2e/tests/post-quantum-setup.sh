#!/usr/bin/env bash
# Sets the container up: an upstream sshd with an ML-DSA host key that lets in two ML-DSA keys,
# one the reflector has in a file and one an agent holds; and a reflector with an ML-DSA host key
# only, for a client whose key is ML-DSA. It prints the fingerprints of the key in the file and
# of the agent's.
set -eu
cd /w
ssh-keygen -q -t mldsa44-ed25519 -N '' -f up_hostkey
ssh-keygen -q -t mldsa44-ed25519 -N '' -f reflector/upstream_key
ssh-keygen -q -t mldsa44-ed25519 -N '' -f agent_key
ssh-keygen -q -t mldsa44-ed25519 -N '' -f client -C client
install -d -o up -m 700 /home/up/.ssh
cat reflector/upstream_key.pub agent_key.pub > /home/up/.ssh/authorized_keys
chown up /home/up/.ssh/authorized_keys; chmod 600 /home/up/.ssh/authorized_keys
fingerprint() { ssh-keygen -l -E sha256 -f "$1" | cut -d' ' -f2; }
agent_key=$(fingerprint agent_key.pub)

git init -q -b main seed
git -C seed -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for repository in repo agent; do
  git init -q --bare -b main "/srv/pq/$repository.git"
  git -C seed push -q "/srv/pq/$repository.git" main
done
chown -R up /srv/pq
printf '%s\n' 'Port 2201' 'ListenAddress 127.0.0.1' 'HostKey /w/up_hostkey' 'AllowUsers up' \
  'PasswordAuthentication no' 'LogLevel VERBOSE' > up_sshd
/usr/sbin/sshd -f /w/up_sshd -E /w/up_sshd.log

eval "$(ssh-agent -s -a /w/agent.sock)" >/dev/null
ssh-add -q agent_key

cat > reflector/config.toml <<END
listen = "127.0.0.1:2222"
host_keys = ["ssh_host_mldsa44-ed25519_key"]
agent = "/w/agent.sock"

[identities]
alice = ["$(cat client.pub)"]

[upstream_credentials]
key = [{ key_file = "upstream_key" }]
agent = [{ agent = "$agent_key" }]

# A plain git server with repo.git, which git also opens for repo.
[[upstream_paths]]
url = "ssh://up@127.0.0.1:2201/**"
mode = "filesystem"

[hosts."127.0.0.1"]
keys = ["$(cut -d' ' -f1,2 up_hostkey.pub)"]

[[rewrites]]
path = "/up/*"
url = "ssh://up@127.0.0.1:2201/srv/pq/*"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/pq/agent.git"
upstream_credential = "agent"

[[repositories]]
identities = ["alice"]
url = "ssh://up@127.0.0.1:2201/srv/pq/*"
upstream_credential = "key"
END
git-reflector -c reflector/config.toml host-key "[127.0.0.1]:2222" > known_hosts
nohup git-reflector -c reflector/config.toml serve > reflector.log 2>&1 &
for _ in $(seq 100); do (echo > /dev/tcp/127.0.0.1/2222) 2>/dev/null && break; sleep 0.1; done
fingerprint reflector/upstream_key.pub
echo "$agent_key"
