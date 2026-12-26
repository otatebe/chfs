#!/bin/sh

set -eux

ENV=./test-env.sh
[ $# -gt 0 ] && ENV=./test-env2.sh

. $ENV

trap 'rm -f $BACKEND/test-*' 0 1 2 15

# test
(cd test && make)

# chfsctl start
. ./test-start.sh

# regression test
test/test
test/create_race

# stagein
(cd $BACKEND && chstagein README && mv README README.bak &&
	$CFS cat $APATH/README && mv README.bak README)

# cache
cp ~/chfs/configure $BACKEND
$CFS diff ~/chfs/configure $APATH/configure
rm $BACKEND/configure
s1=$(wc ~/chfs/configure | awk '{ print $3 }')
s2=$($CFS wc $APATH/configure | awk '{ print $3 }')
[ $s1 = $s2 ]
s1=$(ls -l ~/chfs/configure | awk '{ print $5 }')
s2=$($CFS ls -l $APATH/configure | awk '{ print $5 }')
[ $s1 = $s2 ]

# partial writes at the start of chunks of a file only in the backend
head -c 100000 ~/chfs/configure > $BACKEND/test-partial
cp $BACKEND/test-partial $BACKEND/test-partial.exp
for f in test-partial test-partial.exp; do
	[ $f = test-partial ] && P="$CFS" D=$APATH || P= D=$BACKEND
	printf AB | $P dd of=$D/$f bs=2 count=1 conv=notrunc,nocreat \
		2> /dev/null
	printf CD | $P dd of=$D/$f bs=2 seek=32768 count=1 \
		conv=notrunc,nocreat 2> /dev/null
done
$CFS cmp $APATH/test-partial $BACKEND/test-partial.exp

# O_CREAT and O_EXCL of a file only in the backend
printf 0123456789 > $BACKEND/test-creat
printf X | $CFS dd of=$APATH/test-creat bs=1 seek=3 conv=notrunc 2> /dev/null
[ "$($CFS cat $APATH/test-creat)" = 012X456789 ]
printf 0123456789 > $BACKEND/test-excl
if printf X | $CFS dd of=$APATH/test-excl conv=excl 2> /dev/null; then false; fi
[ "$($CFS cat $APATH/test-excl)" = 0123456789 ]

# chfind
chfind $APATH

# ior
sh ./test-ior.sh

# rdbench
sh ./test-rdbench.sh

# chfsctl stop
sh ./test-stop.sh

# ior in backend
sh ./test-ior-verify.sh

ls -l $BACKEND

# viz.py
sh ./test-rdbench-viz.sh

ls -l $BACKEND/rdbench*
rm -rf $BACKEND/rdbench*

# write-back errors
sh ./test-flush-error.sh

# writes during the flush
sh ./test-flush-race.sh

# failed flushes, and dirty data left at stop
sh ./test-flush-retry.sh

# no space without a backend
sh ./test-no-space-nobackend.sh

# Mercury auto_sm
sh ./test-auto-sm.sh

# chfsctl status
[ X$MDIR = X ] && OPT= || OPT="-m $MDIR"
chfsctl -h hosts $OPT status

echo OK
