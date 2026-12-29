#!/bin/sh

# the data in the scratch directory is limited by the -s option.  The data over
# the limit is only in the backend.  In pmemkv, the limit is 70% of
# the pool except the overhead of 32 MiB

set -eux

# chfsd is installed in sbin
CHFSD=$(dirname $(command -v chfsctl))/../sbin/chfsd
if ldd $CHFSD | grep -q pmemkv; then
	PMEMKV=1
	LIMIT=50331648
	LIMIT_UNIT=48MiB
	# the data should be larger than the limit
	export NUM_FILES=300
	# the pool is not in persistent memory.  msync() for each write is slow
	export PMEM_IS_PMEM_FORCE=1
else
	PMEMKV=0
	LIMIT=1048576
	LIMIT_UNIT=1MiB
fi

HOSTS=/tmp/cache-limit-hosts.$$
SCR=/tmp/cache-limit-scr.$$
BACK=/tmp/cache-limit-back.$$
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
	# the size of the pool is not changed
	[ $PMEMKV = 0 ] || return 0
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

# without a backend.  $LIMIT_UNIT is the same as $LIMIT
start -s $LIMIT_UNIT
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

# files staged in are also evicted
rm -rf $BACK/*
start -b $BACK -s $LIMIT -O "-B sub"
CHFS_SUBDIR_PATH=sub test/cache_limit stagein $BACK || st=1
check_usage
stop
chfsctl -h $HOSTS -c $SCR clean

# evicted data is not available without -b
rm -rf $BACK/*
start -b $BACK -s $LIMIT
test/cache_limit write $BACK || st=1
stop
unset CHFS_BACKEND_PATH
start
CHFS_ASYNC_ACCESS=1 test/cache_limit nobackend || st=1
stop
chfsctl -h $HOSTS -c $SCR clean

# the backend is full.  A write fails, and the cache does not grow
rm -rf $BACK/*
sudo mount -t tmpfs -o size=2m,uid=$(id -u),gid=$(id -g) tmpfs $BACK
start -b $BACK -s $LIMIT
test/cache_limit full || st=1
check_usage
env -u CHFS_BACKEND_PATH test/cache_limit full || st=1
stop
# chfsd may still be running after chfsctl stop
for i in $(seq 30); do
	sudo umount $BACK 2> /dev/null && break
	sleep 1
done
if mountpoint -q $BACK; then
	echo $BACK: cannot unmount
	exit 1
fi
ls -A $BACK
rm -rf $SCR $BACK
rm -f $HOSTS
exit $st
