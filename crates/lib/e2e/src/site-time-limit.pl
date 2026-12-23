#!/usr/bin/perl
# Runs a command in a process group of its own, and kills the whole group if the command takes
# longer than its limit. It exits as the command did, with 124 if it was killed for its time,
# and with 1 if a signal ended it.
#   usage: site-time-limit.pl <the limit, in seconds> <the command> [<its arguments>...]
my $seconds = shift;
my $pid = fork;
if (!$pid) { setpgrp(0, 0); exec @ARGV or die }
$SIG{ALRM} = sub { kill "KILL", -$pid; exit 124 };
alarm $seconds;
waitpid $pid, 0;
exit($? >> 8 || ($? & 127 ? 1 : 0));
