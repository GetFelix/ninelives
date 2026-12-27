#!/bin/bash
c=tools/cluster.sh; out=${OUT:-/tmp/shots}; mkdir -p "$out"
export DISPLAY=:97 XDG_RUNTIME_DIR=$HOME LIBGL_ALWAYS_SOFTWARE=1 WEBKIT_DISABLE_COMPOSITING_MODE=1
Xvfb $DISPLAY -screen 0 1440x900x24 >/dev/null 2>&1 & sleep 2
$c app; sleep 15
shot() { sleep "${2:-3}"; import -window root "$out/$1.png"; }
click() { xdotool mousemove $1 $2 click 1; sleep .5; }
shot 01-overview
click 84 133; shot 02-programs; click 340 487; shot 03-check 6
xdotool mousemove 800 700; xdotool click --repeat 15 --delay 60 5; shot 04-check-down
click 84 165; shot 05-library 6
click 84 246; shot 06-machines
click 84 408; shot 07-activity
click 84 133; shot 08-programs 5
