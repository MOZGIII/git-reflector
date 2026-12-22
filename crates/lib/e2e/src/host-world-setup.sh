#!/usr/bin/env bash
# Sets a world up on the host itself, in the directory $W and nowhere else, as the user who
# runs it and without root: the upstream's repositories and its sshd, on port $PORT of
# 127.0.0.1, the agent with two keys, one the upstream lets in and one it doesn't know, and the
# clients' keys. The sshd lets in only the keys made here, each for git and nothing else. It
# prints the two fingerprints, the first of the key the upstream lets in.
set -eu
cd "$W"
for key in up_hostkey host_key_in_agent other_agent_key deploy alice bob rogue; do
  ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$key"
done
# Whoever logs in with one of these keys gets git and nothing else, as a user whose shell is
# git-shell would. The variable is for sshd to fill in.
# shellcheck disable=SC2016
only_git='command="git-shell -c \"$SSH_ORIGINAL_COMMAND\"",restrict'
{ echo "$only_git $(cat host_key_in_agent.pub)"; echo "$only_git $(cat deploy.pub)"; } > authorized_keys
chmod 600 authorized_keys

git init -q -b main seed
git -C seed -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m init
for repository in myorg/backend myorg/docs otherorg/secret; do
  git init -q --bare -b main "$W/git/$repository.git"
  git -C seed -c push.negotiate=false push -q "$W/git/$repository.git" main
done
# The backend asks for signed pushes, and keeps the certificate of the last one.
git -C "$W/git/myorg/backend.git" config receive.certNonceSeed e2e
cat > "$W/git/myorg/backend.git/hooks/pre-receive" <<'HOOK'
#!/bin/sh
[ -z "$GIT_PUSH_CERT" ] || git cat-file blob "$GIT_PUSH_CERT" > "$GIT_DIR/last-push-cert"
HOOK
chmod 755 "$W/git/myorg/backend.git/hooks/pre-receive"

# Nothing of the system's sshd is used or changed: this one has its own configuration, host
# key and list of keys, all in $W, and its process id there, for the world to end it by.
cat > up_sshd <<END
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/up_hostkey
PidFile $W/up_sshd.pid
AuthorizedKeysFile $W/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers $(id -un)
AcceptEnv GIT_PROTOCOL
LogLevel ERROR
END
sshd=$(command -v sshd || echo /usr/sbin/sshd)
"$sshd" -f "$W/up_sshd" -E "$W/up_sshd.log"

eval "$(ssh-agent -s -a "$W/agent.sock")" >/dev/null
echo "$SSH_AGENT_PID" > agent.pid
ssh-add -q other_agent_key host_key_in_agent
mkdir -p reflector home-alice home-bob home-rogue
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 up_hostkey.pub)" > reflector/known_hosts
ssh-keygen -lf host_key_in_agent.pub | cut -d' ' -f2
ssh-keygen -lf other_agent_key.pub | cut -d' ' -f2
