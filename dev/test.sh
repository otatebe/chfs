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

# symlinks, only in the backend, and created in CHFS.  They are followed by the
# kernel, so it is only for chfuse
if [ X$MDIR != X ]; then
	ln -s test-creat $BACKEND/test-link
	[ "$(readlink $APATH/test-link)" = test-creat ]
	[ "$(cat $APATH/test-link)" = 012X456789 ]
	ln -s test-creat $APATH/test-link2
	[ "$(readlink $APATH/test-link2)" = test-creat ]
	[ "$(cat $APATH/test-link2)" = 012X456789 ]
	echo append >> $APATH/test-link2
	[ "$(cat $APATH/test-creat)" = 012X456789append ]
	ln -s test-none $APATH/test-link3
	[ "$(readlink $APATH/test-link3)" = test-none ]
fi

# rewrite an existing file with shorter data
$CFS sh -c "echo 0123456789 > $APATH/test-trunc; echo ab > $APATH/test-trunc"
[ "$($CFS cat $APATH/test-trunc)" = ab ]
# only in the backend
printf 0123456789 > $BACKEND/test-trunc2
$CFS sh -c "echo ab > $APATH/test-trunc2"
[ "$($CFS cat $APATH/test-trunc2)" = ab ]

# copy from CHFS
$CFS cp $APATH/test-partial $BACKEND/test-cp
$CFS cmp $APATH/test-partial $BACKEND/test-cp

# append to a new file, and to a file of several chunks only in the backend
$CFS sh -c "echo 1 > $APATH/test-append; echo 2 >> $APATH/test-append"
$CFS sh -c "echo 3 >> $APATH/test-append"
[ "$($CFS cat $APATH/test-append | tr -d '\n')" = 123 ]
head -c 200000 ~/chfs/configure > $BACKEND/test-append2
cp $BACKEND/test-append2 $BACKEND/test-append2.exp
echo append >> $BACKEND/test-append2.exp
$CFS sh -c "echo append >> $APATH/test-append2"
$CFS cmp $APATH/test-append2 $BACKEND/test-append2.exp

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

# O_TRUNC of existing files
sh ./test-trunc.sh

# failed flushes, and dirty data left at stop
sh ./test-flush-retry.sh

# no space without a backend
sh ./test-no-space-nobackend.sh

# the limit of the data in the scratch directory
sh ./test-cache-limit.sh

# files without the write permission
sh ./test-read-only.sh

# no space in the scratch directory
sh ./test-no-space.sh

# Mercury auto_sm
sh ./test-auto-sm.sh

# chfsctl status
[ X$MDIR = X ] && OPT= || OPT="-m $MDIR"
chfsctl -h hosts $OPT status

echo OK
