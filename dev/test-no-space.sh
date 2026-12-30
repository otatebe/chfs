#!/bin/sh

# when the scratch directory is full, data is written to the backend, and is
# read via CHFS.  Without a free inode, files are created in the backend.
# The scratch directory is a tmpfs of 8 MiB.  In pmemkv, the data is limited
# by the size of the pool, see test-cache-limit.sh

set -eux

# chfsd is installed in sbin
CHFSD=$(dirname $(command -v chfsctl))/../sbin/chfsd
! ldd $CHFSD | grep -q pmemkv || exit 0

HOSTS=/tmp/no-space-hosts.$$
SCR=/tmp/no-space-scr.$$
BACK=/tmp/no-space-back.$$
st=0
# the whole CHFS corresponds to the backend directory
unset MDIR

# set by test-asan.sh
XOPT=
[ X${ASAN_OPTIONS:-} = X ] || XOPT="$XOPT -x ASAN_OPTIONS=$ASAN_OPTIONS"
[ X${LSAN_OPTIONS:-} = X ] || XOPT="$XOPT -x LSAN_OPTIONS=$LSAN_OPTIONS"

# mount_option flush_wait
start() {
	mkdir -p $SCR $BACK
	sudo mount -t tmpfs -o size=8m,uid=$(id -u),gid=$(id -g)$1 tmpfs $SCR
	eval $(chfsctl -h $HOSTS -c $SCR $XOPT -L log -b $BACK \
		-O "-U $2" start)
}

stop() {
	chfsctl -h $HOSTS -c $SCR stop > /dev/null 2>&1 || :
	# chfsd may still be running after chfsctl stop
	for i in $(seq 30); do
		sudo umount $SCR 2> /dev/null && break
		sleep 1
	done
	if mountpoint -q $SCR; then
		echo $SCR: cannot unmount
		exit 1
	fi
	! mountpoint -q $BACK || sudo umount $BACK
	rm -rf $SCR $BACK
}

# chunk_size free_pages async flush_wait
run() {
	start "" $4
	CHFS_ASYNC_ACCESS=$3 timeout 100 test/no_space $1 $2 $BACK $SCR ||
		st=1
	stop
}

# async.  All inodes are used by empty files
run_no_inode() {
	start ,nr_inodes=20 0
	i=0
	while touch $SCR/fill$i 2> /dev/null; do i=$((i + 1)); done
	CHFS_ASYNC_ACCESS=$1 timeout 100 test/no_inode || st=1
	stop
}

# the backend directory is also a tmpfs of 8 MiB
run_both() {
	mkdir -p $BACK
	sudo mount -t tmpfs -o size=8m,uid=$(id -u),gid=$(id -g) tmpfs $BACK
	start "" 100
	timeout 100 test/no_space_both $SCR $BACK || st=1
	stop
}

hostname > $HOSTS

# -U 100: only chfs_sync() and a write without space flush chunks
run 4096 0 0 100
run 4096 0 1 10
run 8192 1 0 10
run 8192 1 1 100
run 65536 3 0 100
run 65536 3 1 10
run 65536 0 1 100
run_no_inode 0
run_no_inode 1
run_both

rm -f $HOSTS
exit $st
