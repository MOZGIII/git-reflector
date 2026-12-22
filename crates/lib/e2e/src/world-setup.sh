#!/usr/bin/env bash
# Sets a world up: the upstream's repositories and its sshd, the agent with two keys, one the
# upstream lets in and one it doesn't know, and the clients' keys. It prints the two
# fingerprints, the first of the key the upstream lets in.
set -eu
cd /w
for key in up_hostkey host_key_in_agent other_agent_key deploy alice bob rogue; do
  ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$key"
done
install -d -o up -m 700 /home/up/.ssh
{ cat host_key_in_agent.pub; echo "restrict $(cat deploy.pub)"; } > /home/up/.ssh/authorized_keys
chown up /home/up/.ssh/authorized_keys

git init -q -b main seed
git -C seed -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for repository in myorg/backend myorg/docs otherorg/secret; do
  git init -q --bare -b main "/srv/git/$repository.git"
  git -C seed -c push.negotiate=false push -q "/srv/git/$repository.git" main
done
# The backend asks for signed pushes, and keeps the certificate of the last one.
git -C /srv/git/myorg/backend.git config receive.certNonceSeed e2e
cat > /srv/git/myorg/backend.git/hooks/pre-receive <<'HOOK'
#!/bin/sh
[ -z "$GIT_PUSH_CERT" ] || git cat-file blob "$GIT_PUSH_CERT" > "$GIT_DIR/last-push-cert"
HOOK
chmod 755 /srv/git/myorg/backend.git/hooks/pre-receive
chown -R up /srv/git
printf '%s\n' 'Port 2201' 'ListenAddress 127.0.0.1' 'HostKey /w/up_hostkey' 'AllowUsers up' \
  'PasswordAuthentication no' 'AcceptEnv GIT_PROTOCOL' 'LogLevel ERROR' > up_sshd
/usr/sbin/sshd -f /w/up_sshd

eval "$(ssh-agent -s -a /w/agent.sock)" >/dev/null
ssh-add -q other_agent_key host_key_in_agent
mkdir -p reflector home-alice home-bob home-rogue
echo "[127.0.0.1]:2201 $(cut -d' ' -f1,2 up_hostkey.pub)" > reflector/known_hosts
ssh-keygen -lf host_key_in_agent.pub | cut -d' ' -f2
ssh-keygen -lf other_agent_key.pub | cut -d' ' -f2
