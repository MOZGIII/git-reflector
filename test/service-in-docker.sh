#!/usr/bin/env bash
# Runs test/service.sh in a throwaway Debian container that boots systemd, against a
# git-reflector binary built on this machine. The binary must run on Debian trixie's glibc.
# systemd needs its control groups writable: the container gets CAP_SYS_ADMIN and no AppArmor
# profile, enough to remount its own control group tree, and isn't privileged beyond that.
#   usage: test/service-in-docker.sh [path/to/git-reflector]
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "${1:-$HERE/target/debug/git-reflector}")
NAME=git-reflector-service-test-$$
docker run -d --rm --name "$NAME" \
  --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --tmpfs /run --tmpfs /run/lock -e container=docker \
  -v "$HERE/test:/test:ro" \
  -v "$BIN:/usr/local/bin/git-reflector:ro" \
  debian:trixie bash -c '
    set -e
    printf "%s" "git-reflector test sandbox: this system may be changed and thrown away" \
      > /run/git-reflector-test-sandbox
    mount -o remount,rw /sys/fs/cgroup
    apt-get update -qq >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd iproute2 >/dev/null
    exec /sbin/init
  ' >/dev/null
trap 'docker kill "$NAME" >/dev/null 2>&1 || true' EXIT
# The container installs systemd and then boots it.
for _ in $(seq 1 150); do
  case $(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true) in
    running|degraded) BOOTED=1; break ;;
  esac
  if [ -z "$(docker ps -q -f "name=^$NAME\$")" ]; then break; fi
  sleep 2
done
[ -n "${BOOTED:-}" ] || { echo "systemd didn't boot in the container" >&2; exit 1; }
docker exec "$NAME" /test/service.sh /usr/local/bin/git-reflector
