#!/bin/sh

set -eux

# A chunk written while it is being flushed should be flushed again.
# The flush is held by a read lease on the backend file, which needs the
# backend directory on a local file system of the same kernel
. ./test-start.sh
st=0
test/flush_race $BACKEND || st=1
sh ./test-stop.sh
chfsctl -h hosts clean
rm -f $BACKEND/flush-race
exit $st
