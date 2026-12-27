#!/bin/bash
# The guide on a macOS runner: emulated (no hvf here), and as root, since a
# program that no terminal started may not use the local network otherwise.
set -x
export NINELIVES_DEV=$HOME/nl; c="sudo -E env PATH=$PATH /usr/bin/python3 scripts/dev_cluster.py"
mkdir -p /tmp/out
logs() { sudo cp -R $NINELIVES_DEV/logs /tmp/out/; sudo chmod -R a+rX /tmp/out; }
(while sleep 60; do echo "$(date +%T) $(uptime | sed 's/.*load/load/') $(sysctl -n vm.swapusage)"; for f in $(sudo ls -t $NINELIVES_DEV/logs | grep console | head -2); do sudo tail -n 1 $NINELIVES_DEV/logs/$f | cut -c1-160; done; done) & w=$!
time $c up --cores 1 --kit ~/kit; code=$?
kill $w; $c status; logs
if [ $code != 0 ]; then for f in /tmp/out/logs/*; do echo "== $f"; tail -25 $f | cut -c1-300; done; exit 1; fi
$c fx library start getfelix/threshold-alert --as load --set above=5 --copies 1
$c fx ls /proc
$c app; sleep 10
($c readings load-alert --seconds 60 > /tmp/r.txt 2>&1 &)
sleep 30; screencapture -x /tmp/out/app.png
$c fx ls /node; timeout 20 $c fx cat /proc/load-alert | head -5; head -5 /tmp/r.txt
time $c stop core-1; time $c start core-1; sleep 60; $c status
time $c down; $c status; time $c up; $c status; $c fx ls /proc; logs
$c reset; $c status
