#!/usr/bin/env bash
# Runs test/pq-interop.sh in a throwaway Debian sid container, whose OpenSSH is 10.6 or later,
# against a git-reflector binary built on this machine. The binary must run on sid's glibc.
#   usage: test/pq-interop-in-docker.sh [path/to/git-reflector]
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "${1:-$HERE/target/debug/git-reflector}")
exec docker run --rm \
  -v "$HERE/test:/test:ro" \
  -v "$BIN:/usr/local/bin/git-reflector:ro" \
  debian:sid bash -c '
    set -e
    printf "%s" "git-reflector test sandbox: this system may be changed and thrown away" \
      > /run/git-reflector-test-sandbox
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      git openssh-server openssh-client ca-certificates >/dev/null
    /test/pq-interop.sh /usr/local/bin/git-reflector
  '
