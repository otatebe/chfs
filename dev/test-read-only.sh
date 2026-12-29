#!/bin/sh

# files are created with a mode without the permission of the owner

set -eux

HOSTS=/tmp/read-only-hosts.$$
SCR=/tmp/read-only-scr.$$
BACK=/tmp/read-only-back.$$
# larger than the overhead in pmemkv
LIMIT=1MiB
CHFSD=$(dirname $(command -v chfsctl))/../sbin/chfsd
! ldd $CHFSD | grep -q pmemkv || LIMIT=48MiB
st=0
# the whole CHFS corresponds to the backend directory
unset MDIR

# set by test-asan.sh
XOPT=
[ X${ASAN_OPTIONS:-} = X ] || XOPT="$XOPT -x ASAN_OPTIONS=$ASAN_OPTIONS"
[ X${LSAN_OPTIONS:-} = X ] || XOPT="$XOPT -x LSAN_OPTIONS=$LSAN_OPTIONS"
start() {
	eval $(chfsctl -h $HOSTS -c $SCR $XOPT -L log "$@" start)
}
finish() {
	chfsctl -h $HOSTS -c $SCR stop > /dev/null 2>&1 || :
	chfsctl -h $HOSTS -c $SCR clean
}

hostname > $HOSTS
mkdir -p $SCR $BACK

start
env -u CHFS_BACKEND_PATH test/read_only || st=1
finish

# -f 4: chunks of a file are flushed concurrently
start -b $BACK -f 4
test/read_only $BACK || st=1
finish

# chunks are evicted, and are written to the backend by concurrent RPCs
start -b $BACK -s $LIMIT -f 4
CHFS_ASYNC_ACCESS=1 test/read_only $BACK || st=1
finish

start -b $BACK -O "-B sub"
CHFS_SUBDIR_PATH=sub test/read_only stagein $BACK || st=1
finish

ls -A $BACK
rm -rf $SCR $BACK
rm -f $HOSTS
exit $st
