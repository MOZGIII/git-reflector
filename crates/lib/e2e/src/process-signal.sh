#!/bin/sh
# Sends a signal to a program that was left running where this runs, whose process id is in a
# file there. The file is written as the program starts, which may be a moment away, so it is
# waited for first. A program that has ended already gets no signal.
#   usage: process-signal.sh <the signal's name, such as TERM> <the file with the process id>
signal=$1; pid_file=$2
for _ in $(seq 100); do [ -s "$pid_file" ] && break; sleep 0.05; done
kill "-$signal" "$(cat "$pid_file")" 2>/dev/null
