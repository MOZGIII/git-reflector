#!/usr/bin/env bash
# Succeeds if the metrics listener of a reflector that runs as a service answers a GET of
# /metrics on its port, 9464 of 127.0.0.1, with the reflector's build information. It takes no
# arguments.
set -e
exec 3<>/dev/tcp/127.0.0.1/9464
printf 'GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' >&3
grep -q '^git_reflector_build_info' <&3
