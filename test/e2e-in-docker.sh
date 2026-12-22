#!/usr/bin/env bash
# Runs test/e2e.sh in a throwaway Debian container, against a git-reflector binary built on
# this machine. The binary must run on Debian trixie's glibc.
#   usage: test/e2e-in-docker.sh [path/to/git-reflector]
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "${1:-$HERE/target/debug/git-reflector}")
exec docker run --rm \
  -v "$HERE/test:/test:ro" \
  -v "$HERE/api:/api:ro" \
  -v "$BIN:/usr/local/bin/git-reflector:ro" \
  debian:trixie bash -c '
    set -e
    printf "%s" "git-reflector test sandbox: this system may be changed and thrown away" \
      > /run/git-reflector-test-sandbox
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      git openssh-server openssh-client openssh-sftp-server ca-certificates jq >/dev/null
    /test/e2e.sh /usr/local/bin/git-reflector
  '
