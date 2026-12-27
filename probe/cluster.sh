#!/bin/bash
# The whole of the guide, on a runner.
set -x
c=tools/cluster.sh
time $c up --kit ~/kit; code=$?
$c status
if [ $code != 0 ]; then for f in ~/.ninelives-dev/logs/*; do echo "== $f"; grep -a -v "ninelives-init {.*\"step\":\"cgroup" $f | tail -25 | cut -c1-300; done; exit 1; fi
ping -c 2 10.77.0.21
$c readings readings --seconds 5
$c fx library start getfelix/threshold-alert --as load --in in=readings --set above=1 --copies 1 --module ~/.ninelives-dev/kit/wasm/threshold.wasm
$c readings readings --seconds 8
$c fx ls /app; $c fx ls /node
$c fx cat /proc/load-alert
time $c down; $c status
time $c up; $c fx cat /proc/load-alert
