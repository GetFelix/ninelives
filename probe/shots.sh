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
key ctrl+a; xdotool type load; key Tab; shot 05-name
xdotool type readings; key Tab; shot 06-stream
key Tab Tab Tab; xdotool type 10; shot 07-limit 10
key Return; shot 08-started 12
go programs; shot 09-programs
go load-alert; shot 10-program 8
go machines; shot 11-machines
