#!/bin/sh

# without a backend, a write fails by ENOSPC when the scratch directory or
# the pmemkv pool of the server is full.  The scratch directory is a tmpfs
# of 1 MiB, or the pmemkv pool is 16 MiB

set -eux

HOSTS=/tmp/no-space-hosts.$$
SCR=/tmp/no-space-scr.$$
st=0

# chfsd is installed in sbin
CHFSD=$(dirname $(command -v chfsctl))/../sbin/chfsd
if ldd $CHFSD | grep -q pmemkv; then
	PMEMKV=1 SIZE=64 OPT="-s $((16 << 20))"
else
	PMEMKV=0 SIZE="4 short" OPT=
fi

hostname > $HOSTS
mkdir -p $SCR
[ $PMEMKV = 1 ] ||
	sudo mount -t tmpfs -o size=1m,uid=$(id -u),gid=$(id -g) tmpfs $SCR
eval $(chfsctl -h $HOSTS -c $SCR $OPT -L log start)
for async in 0 1; do
	env -u CHFS_BACKEND_PATH CHFS_ASYNC_ACCESS=$async \
		test/no_space_nobackend $SIZE || st=1
done
chfsctl -h $HOSTS -c $SCR stop > /dev/null 2>&1 || :
# chfsd may still be running after chfsctl stop
if [ $PMEMKV = 0 ]; then
	for i in $(seq 30); do
		sudo umount $SCR 2> /dev/null && break
		sleep 1
	done
	if mountpoint -q $SCR; then
		echo $SCR: cannot unmount
		exit 1
	fi
fi
rm -rf $SCR
rm -f $HOSTS
exit $st
