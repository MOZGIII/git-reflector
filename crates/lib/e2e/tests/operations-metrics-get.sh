#!/usr/bin/env bash
# Asks an HTTP listener on 127.0.0.1 for a path, and prints the response, headers and all.
#   usage: operations-metrics-get.sh <the listener's port> <the path to GET>
exec 3<>"/dev/tcp/127.0.0.1/$1"
printf 'GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' "$2" >&3
cat <&3
