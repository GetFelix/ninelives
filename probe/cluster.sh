#!/bin/bash
# The whole of the guide, on a runner.
set -x
c=tools/cluster.sh
time $c up --kit ~/kit || { for f in ~/.ninelives-dev/logs/*; do echo "== $f"; tail -8 $f | cut -c1-300; done; exit 1; }
OUT=/tmp/shots timeout 240 probe/shots.sh
cat ~/.ninelives-dev/logs/shop.log | head -8; tail -2 ~/.ninelives-dev/logs/shop.log
time $c shop --order 1450
$c fx cat /proc/order-check --last 2
at=$($c fx cat /proc/order-check --last 1 | sed -n 's/^\(@[0-9]*\)  output.*/\1/p' | tail -1); $c fx why "/proc/order-check$at"
$c fx what-if /proc/order-check --set first-order-over=50 --output decision | head -30
h=$($c fx ls /node | grep -m1 'holds [2-9]' | cut -d/ -f1); h=${h:-core-1}; $c fx ls /node
$c shop --orders 20 > /tmp/moved.txt 2>&1 & w=$!
sleep 4; $c stop $h; wait $w; cat /tmp/moved.txt; $c fx ls /node; $c status
DISPLAY=:97 import -window root /tmp/shots/20-moved.png
$c start $h; $c down; time $c up; $c fx cat /proc/order-check --last 1; $c reset
