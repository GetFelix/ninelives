#!/bin/bash
# Mission control on the cluster, a picture at each step.
c=tools/cluster.sh; out=${OUT:-/tmp/shots}; mkdir -p "$out"
export DISPLAY=:97 XDG_RUNTIME_DIR=$HOME LIBGL_ALWAYS_SOFTWARE=1 WEBKIT_DISABLE_COMPOSITING_MODE=1
Xvfb $DISPLAY -screen 0 1440x900x24 >/dev/null 2>&1 & sleep 2
$c app; sleep 15
shot() { sleep "${2:-3}"; import -window root "$out/$1.png"; echo "shot $1: $(xdotool search --name . getwindowname %@ 2>/dev/null | tail -1)"; }
key() { xdotool key --delay 200 "$@"; }
go() { key ctrl+k; xdotool type "$1"; key Return; }
shot 01-overview
go library; shot 02-library
go "threshold alert"; shot 03-entry
xdotool mousemove 1288 157 click 1; shot 04-form 10
click() { xdotool mousemove $1 $2; xdotool click --repeat ${3:-1} --delay 60 1; sleep .5; }
click 634 293 3; xdotool type load; shot 05-name
click 634 520 3; xdotool type 1; shot 06-copies
key Tab Tab Tab; xdotool type 5; shot 07-limit 6
key Return; shot 08-started 8
(tools/cluster.sh readings load-alert --seconds 130 > /tmp/r.txt 2>&1 &)
go programs; shot 09-programs
go load-alert; shot 10-program 15; click 1300 500; shot 10b-program 10
go machines; shot 11-machines; go overview; shot 12-overview
