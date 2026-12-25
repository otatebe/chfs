#!/bin/sh

# A failed flush should be retried, and dirty data left at stop should be
# flushed at the next start without clean.  The flush fails while the
# backend directory is not writable

set -eux

[ X$MDIR = X ] && OPT= || OPT="-m $MDIR"
D=flush-retry
st=0

start() {
	eval $(chfsctl -h hosts $OPT -b $CHFS_BACKEND -f 2 -L log -O "-U 1" \
		start)
}

# waits for the file in the backend with the content
wait_backend() {
	for i in $(seq $3); do
		[ "$(cat $BACKEND/$D/$1 2> /dev/null)" = $2 ] && return 0
		sleep 1
	done
	return 1
}

chfsctl -h hosts $OPT stop 2> /dev/null || :
chfsctl -h hosts clean
rm -rf $BACKEND/$D
mkdir $BACKEND/$D
start

# retried after 1, 2, 4, 8 and 16 seconds
chmod 555 $BACKEND/$D
$CFS sh -c "printf retry > $APATH/$D/f"
sleep 5
[ ! -f $BACKEND/$D/f ] || st=1
chmod 755 $BACKEND/$D
wait_backend f retry 40 || st=1

# left dirty at stop, and flushed at the next start
chmod 555 $BACKEND/$D
$CFS sh -c "printf restart > $APATH/$D/g"
sleep 5
chfsctl -h hosts $OPT stop
[ ! -f $BACKEND/$D/g ] || st=1
chmod 755 $BACKEND/$D
start
wait_backend g restart 30 || st=1

chfsctl -h hosts $OPT stop
chfsctl -h hosts clean
rm -rf $BACKEND/$D
exit $st
