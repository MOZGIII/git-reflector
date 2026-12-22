# Debian with systemd to boot, and a user `tester` for the service to be of.
FROM debian:trixie
# The packages are whatever the release has now: the tests are for what is current, and the
# post-quantum ones for the newest OpenSSH there is.
# hadolint ignore=DL3008
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd iproute2 >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 tester
