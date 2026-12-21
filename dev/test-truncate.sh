#!/bin/sh

set -eux

# truncate and create with O_TRUNC also truncate the backend file
. ./test-start.sh
# the directory in CHFS corresponding to $BACKEND
[ X$CHFS_BACKEND = X/ ] && DIR=$APATH || DIR=.
st=0
test/truncate_backend $BACKEND $DIR || st=1
chfsctl -h hosts $OPT stop > /dev/null 2>&1 || :
chfsctl -h hosts clean
exit $st
