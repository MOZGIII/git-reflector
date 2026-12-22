#!/bin/sh
# Stands by a world on the host, and takes it away if the test that made it goes without doing
# so, as one that is killed does: it ends every program the test left running, whose process
# ids are in files in the world's directory, and removes the directory. It ends by itself once
# the directory is gone.
#   usage: host-world-watch.sh <the test's process id> <the world's directory>
trap '' INT TERM HUP
test_pid=$1; dir=$2
while kill -0 "$test_pid" 2>/dev/null && [ -d "$dir" ]; do sleep 1; done
[ -d "$dir" ] || exit 0
for started in "$dir"/held-*.pid; do
  [ -s "$started" ] && kill "$(cat "$started")" 2>/dev/null
done
rm -rf "$dir"
