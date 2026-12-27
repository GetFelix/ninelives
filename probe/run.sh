#!/bin/bash
# run.sh MODE [sudo]: the link from this Mac to the switch through a guestless qemu
set -u
mode=$1; root=${2:-}
d=$(mktemp -d /tmp/nl.XXXX); cd "$(dirname "$0")/.."
python3 scripts/dev_switch.py --socket $d/s --server 10.77.0.1 52:54:00:4e:4c:0a=10.77.0.10 > $d/switch.log 2>&1 & a=$!
sleep 1
$root qemu-system-aarch64 -M none -nodefaults -display none -monitor none \
  -netdev $mode,id=mac,start-address=10.77.0.1,end-address=10.77.0.254,subnet-mask=255.255.255.0 \
  -netdev stream,id=sw,server=off,addr.type=unix,addr.path=$d/s \
  -netdev hubport,id=h0,hubid=0,netdev=mac -netdev hubport,id=h1,hubid=0,netdev=sw > $d/link.log 2>&1 & b=$!
sleep 3
python3 -u probe/guest.py $d/s > $d/guest.log 2>&1 & c=$!
sleep 2
echo "== $mode ${root:-as $(id -un)}"; ifconfig | grep -A6 -E "^(bridge|vmenet)"; netstat -rn -f inet | grep 10.77
ping -c 5 -i 0.3 10.77.0.10; echo "ping: $?"
python3 - <<'P'
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); ok=0; t=time.time()
for i in range(3000):
    s.sendto(bytes([i&255])*1200,("10.77.0.10",5000))
    try: ok+= s.recvfrom(4096)[0][0]==i&255
    except Exception: pass
    if time.time()-t>10: break
print("udp echo",ok,"of",i+1,"in %.2fs"%(time.time()-t))
P
kill $c; for p in $b $a; do $root kill $p 2>/dev/null; done; pkill -f 'M none'; $root pkill -f 'M none'; sleep 2
for l in switch link guest; do echo "-- $l"; cat $d/$l.log; done
ifconfig | grep -A2 -E "^(bridge|vmenet)"
exit 0
