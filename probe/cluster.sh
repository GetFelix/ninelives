#!/bin/bash
# The whole of the guide, on a runner.
set -x
c=tools/cluster.sh
time $c up --kit ~/kit; code=$?
if [ $code != 0 ]; then $c status; $c fx ls /node; for f in ~/.ninelives-dev/logs/*; do echo "== $f"; grep -a -v "\"step\":\"cgroup" $f | tail -8 | cut -c1-300; done; exit 1; fi
free -m; ps -eo rss,args | grep [q]emu-system | awk '{print $1/1024" MB",$4}'
OUT=/tmp/shots timeout 200 probe/shots.sh
$c fx library start getfelix/threshold-alert --as quick --set above=1 --copies 1
sleep 5; $c fx ls /proc; $c readings quick-alert --seconds 6; $c readings nothing; $c status; $c fx ls /node; $c fx cat /proc/quick-alert
$c stop core-2; for i in 1 2 3 4 5 6 7 8; do date +%T; $c fx ls /node | grep lease; sleep 3; done
$c start core-2; $c stop core-1;  for i in 1 2 3 4 5 6 7 8; do date +%T; $c fx ls /node | grep lease; sleep 3; done; $c start core-1
head -5 /tmp/r.txt; tail -3 /tmp/r.txt; $c fx cat /proc/quick-alert
time $c down; $c status
time $c up; $c fx cat /proc/quick-alert
$c reset; $c status
