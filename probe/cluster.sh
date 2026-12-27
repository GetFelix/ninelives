#!/bin/bash
# The whole of the guide, on a runner.
set -x
c=tools/cluster.sh
time $c up --kit ~/kit; code=$?
if [ $code != 0 ]; then $c status; $c fx ls /node; for f in ~/.ninelives-dev/logs/*; do echo "== $f"; grep -a -v "\"step\":\"cgroup" $f | tail -12 | cut -c1-300; done; exit 1; fi
free -m
$c readings readings --seconds 5
OUT=/tmp/shots timeout 120 probe/shots.sh
$c fx library start getfelix/threshold-alert --as load --in in=readings --set above=1 --copies 1
$c readings readings --seconds 8
$c fx ls /node; $c fx ls /proc/load-alert; $c fx cat /proc/load-alert
$c readings readings --seconds 60 > /tmp/r.txt & 
on=$($c fx cat /node/worker-1/state | head -20); echo "$on"
date +%T; $c stop worker-1; $c stop worker-2; date +%T
for i in 1 2 3 4 5 6; do $c fx ls /node | grep lease; sleep 3; done
$c start worker-1; $c start worker-2
tail -3 /tmp/r.txt; $c fx cat /proc/load-alert
time $c down; $c status
time $c up; $c fx cat /proc/load-alert
$c reset; $c status; pgrep -a "qemu|python3" | head
