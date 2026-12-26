#!/bin/sh

set -eux

# pmemkv does not call msync(2) for each write, which is slow
export PMEM_IS_PMEM_FORCE=1

# truncate existing files, and write shorter data, without a backend
[ X$MDIR = X ] && OPT= || OPT="-m $MDIR"
chfsctl -h hosts $OPT stop 2> /dev/null || :
chfsctl -h hosts clean
eval $(chfsctl -h hosts -x PMEM_IS_PMEM_FORCE=1 -L log start)
st=0
env -u CHFS_BACKEND_PATH test/trunc || st=1
chfsctl -h hosts stop > /dev/null 2>&1 || :

# with a backend
. ./test-start.sh
# the directory in CHFS corresponding to $BACKEND
[ X$CHFS_BACKEND = X/ ] && DIR=$APATH || DIR=.
test/trunc $BACKEND $DIR || st=1
test/trunc_parallel $BACKEND $DIR || st=1
chfsctl -h hosts $OPT stop > /dev/null 2>&1 || :
chfsctl -h hosts clean
exit $st
