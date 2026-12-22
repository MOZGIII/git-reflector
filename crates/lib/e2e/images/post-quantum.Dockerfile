# Debian sid, whose OpenSSH is 10.6 or later, with git and the user `up`, whose shell is
# `git-shell`, for the upstream to log in.
FROM debian:sid
# The packages are whatever the release has now: the tests are for what is current, and the
# post-quantum ones for the newest OpenSSH there is.
# hadolint ignore=DL3008
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      git openssh-server openssh-client ca-certificates >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /w/reflector \
 && useradd -m -s /usr/bin/git-shell up \
 && passwd -d up >/dev/null
