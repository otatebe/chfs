#!/bin/sh

set -eux

# A chunk written while it is being flushed should be flushed again.
# The flush is held by a read lease on the backend file, which needs the
# backend directory on a local file system of the same kernel
. ./test-start.sh
st=0
test/flush_race $BACKEND || st=1
# two flushes of the chunk run concurrently.  The lease is held longer
# than the flush interval (-U 10 by test-start.sh), and the second flush
# thread (-f 2) also starts flushing the chunk
test/flush_race $BACKEND 15 || st=1
# chfsd does not stop when the flushes are repeated forever
chfsctl -h hosts $OPT kill > /dev/null 2>&1 || :
chfsctl -h hosts clean
rm -f $BACKEND/flush-race
exit $st
