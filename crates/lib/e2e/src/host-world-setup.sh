#!/usr/bin/env bash
# Makes the files of a world on the host itself, in the directory $W and nowhere else, as the
# user who runs it and without root: the upstream's repositories, the configuration of its
# sshd, for port $PORT of 127.0.0.1, and the keys of the upstream, the agent and the clients.
# It starts nothing: the world starts the sshd and the agent, and ends them. It prints two
# fingerprints: of the agent's key that the upstream lets in, and of the one it doesn't know.
set -eu
cd "$W"
for key in up_hostkey host_key_in_agent other_agent_key deploy alice bob rogue; do
  ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$key"
done

# Whoever logs in with one of the keys the upstream lets in gets git, for the repositories of
# this world, and nothing else: no other command, and no other repository of the user's.
cat > only-git <<END
#!/bin/sh
case "\$SSH_ORIGINAL_COMMAND" in
  *..*|*"'"*"'"*"'"*) allowed=no ;;
  "git-upload-pack '$W/git/"*"'"|"git-receive-pack '$W/git/"*"'"|"git-upload-archive '$W/git/"*"'") allowed=yes ;;
  *) allowed=no ;;
esac
# The session is in the home this world gave it, where nothing of the user's is: not in the
# user's own, whose shell startup files would have been read to get here.
[ "\$HOME" = "$W/home-upstream" ] || allowed=no
if [ "\$allowed" != yes ]; then
  echo "only git, for the repositories of this test, is served here" >&2
  exit 1
fi
exec git-shell -c "\$SSH_ORIGINAL_COMMAND"
END
chmod 700 only-git
only_git="command=\"$W/only-git\",restrict"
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
# key and list of keys, all in $W, which is its user's alone. A session it starts is the
# user's, in the user's shell, and has a home of this world's: the shell reads its startup
# files from there, where there are none, and not the user's own.
cat > up_sshd <<END
Port $PORT
ListenAddress 127.0.0.1
HostKey $W/up_hostkey
PidFile none
AuthorizedKeysFile $W/authorized_keys
StrictModes no
UsePAM no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
AllowUsers $(id -un)
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
AcceptEnv GIT_PROTOCOL
SetEnv HOME=$W/home-upstream
LogLevel ERROR
END
mkdir -p reflector home-alice home-bob home-rogue home-upstream
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 up_hostkey.pub)" > reflector/known_hosts
ssh-keygen -lf host_key_in_agent.pub | cut -d' ' -f2
ssh-keygen -lf other_agent_key.pub | cut -d' ' -f2
