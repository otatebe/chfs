#!/bin/sh

# without a backend, a write fails by ENOSPC when the scratch directory of
# the server is full

set -eux

HOSTS=/tmp/no-space-hosts.$$
SCR=/tmp/no-space-scr.$$
st=0

hostname > $HOSTS
mkdir -p $SCR
sudo mount -t tmpfs -o size=1m,uid=$(id -u),gid=$(id -g) tmpfs $SCR
eval $(chfsctl -h $HOSTS -c $SCR -L log start)
env -u CHFS_BACKEND_PATH test/no_space_nobackend || st=1
chfsctl -h $HOSTS -c $SCR stop > /dev/null 2>&1 || :
sudo umount $SCR
rmdir $SCR
rm -f $HOSTS
exit $st
