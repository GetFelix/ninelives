#!/bin/bash
# run.sh [sudo]: this Mac's link to the switch through dev_vmnet
set -u
root=${1:-}
d=$(mktemp -d /tmp/nl.XXXX); cd "$(dirname "$0")/.."
clang -O2 -Wall -Wextra -Werror -framework vmnet -o $d/dev_vmnet scripts/dev_vmnet.c || exit 1; [ -n "${ENT:-}" ] && codesign -s - -f --entitlements $ENT $d/dev_vmnet
/usr/bin/python3 scripts/dev_switch.py --socket $d/s --server 10.77.0.1 52:54:00:4e:4c:0a=10.77.0.10 > $d/switch.log 2>&1 & a=$!
for i in $(seq 100); do [ -S $d/s ] && break; sleep 0.1; done
$root $d/dev_vmnet $d/s > $d/link.log 2>&1 & b=$!
sleep 2
python3 -u probe/guest.py $d/s > $d/guest.log 2>&1 & c=$!
sleep 2
echo "== ${root:-as $(id -un)}"; ifconfig | grep -A6 -E "^(bridge|vmenet)"; netstat -rn -f inet | grep 10.77
ping -c 5 -i 0.3 10.77.0.10; echo "ping: $?"
cat > $d/echo.py <<'P'
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); ok=0; t=time.time()
for i in range(5000):
    s.sendto(bytes([i&255])*1200,("10.77.0.10",5000))
    try: ok+= s.recvfrom(4096)[0][0]==i&255
    except Exception: pass
    if time.time()-t>10: break
print("udp echo",ok,"of",i+1,"in %.2fs"%(time.time()-t))
P
echo "as me:"; /usr/bin/python3 $d/echo.py 2>&1 | tail -1; echo "as root:"; sudo /usr/bin/python3 $d/echo.py 2>&1 | tail -1
kill $c; sleep 1; kill $a; sleep 2; pgrep -l dev_vmnet && echo "dev_vmnet did not end with the switch"
for l in switch link guest; do echo "-- $l"; cat $d/$l.log; done
ifconfig | grep -A2 -E "^(bridge|vmenet)"
exit 0
