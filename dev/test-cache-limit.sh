#!/bin/sh

# the data in the scratch directory is limited by the -s option.  The data over
# the limit is only in the backend.  It is not supported by pmemkv

set -eux

# chfsd is installed in sbin
CHFSD=$(dirname $(command -v chfsctl))/../sbin/chfsd
if ldd $CHFSD | grep -q pmemkv; then
	echo skipped: pmemkv
	exit 0
fi

HOSTS=/tmp/cache-limit-hosts.$$
SCR=/tmp/cache-limit-scr.$$
BACK=/tmp/cache-limit-back.$$
LIMIT=1048576
# the metadata in each file, and the last block of the data
FILE_SLACK=8192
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
stop() {
	chfsctl -h $HOSTS -c $SCR stop > /dev/null 2>&1 || :
}
# allocated size of the regular files
check_usage() {
	U=$(find $SCR -type f -printf '%b\n' | awk '{ s += $1 }
		END { print s * 512 }')
	N=$(find $SCR -type f | wc -l)
	echo "usage: $U bytes, $N files"
	[ $U -le $((LIMIT + N * FILE_SLACK)) ] || { echo FAIL: usage; st=1; }
}

# invalid sizes
for s in "" x -1 1X 1iB 1GiBB 1GBB 1.5GiB 16EiB 99999999999999999999; do
	if $CHFSD -s "$s" > /dev/null 2>&1; then
		echo "FAIL: -s '$s' is accepted"
		st=1
	fi
done

hostname > $HOSTS
mkdir -p $SCR $BACK

# -U 100: only a write over the limit flushes chunks
start -b $BACK -s $LIMIT -O "-U 100"
test/cache_limit write $BACK || st=1
check_usage
test/cache_limit check $BACK || st=1
check_usage
stop
# the data in the scratch directory is counted at start
start -b $BACK -s $LIMIT
test/cache_limit check $BACK || st=1
test/cache_limit update $BACK || st=1
stop
chfsctl -h $HOSTS -c $SCR clean

# without a limit after files are evicted
start -b $BACK -s $LIMIT
test/cache_limit write $BACK || st=1
stop
start -b $BACK
test/cache_limit check $BACK || st=1
test/cache_limit update $BACK || st=1
stop
chfsctl -h $HOSTS -c $SCR clean

# without a backend.  1MiB is the same as $LIMIT
start -s 1MiB
env -u CHFS_BACKEND_PATH test/cache_limit nospace || st=1
check_usage
stop
chfsctl -h $HOSTS -c $SCR clean

# files not in the subdirectory corresponding to the backend directory
start -b $BACK -s $LIMIT -O "-B sub"
env -u CHFS_BACKEND_PATH test/cache_limit nospace || st=1
check_usage
stop
chfsctl -h $HOSTS -c $SCR clean
ls -A $BACK
rm -rf $SCR $BACK
rm -f $HOSTS
exit $st
