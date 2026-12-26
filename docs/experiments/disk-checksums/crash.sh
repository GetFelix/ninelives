#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
cd "$(dirname "$0")" || exit 1
for m in $1; do D=c$m; rm -f $D.d $D.m; truncate -s 512M $D.d; truncate -s 64M $D.m
for n in first 2 3 4 5; do echo "== $m boot $n"; ( CACHE=none ./run.sh crashw $m$n $D.d $D.m > $D.log 2>&1 ) & P=$!
 for k in $(seq 140); do grep -q "READY\|== exit" $D.log 2>/dev/null && break; sleep 1; done; sleep $((4+RANDOM%4)); pkill -9 -f "drive file=$D.d" ; wait $P 2>/dev/null; sed -n '/Booting/,$p' $D.log | tail -n +3 | grep -v "^$\|READY"; : > $D.log; done; done
