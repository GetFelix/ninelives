#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
# a program that changes a buffer while it is being written, O_DIRECT, as a guest's swap may
cat > s.py <<'P'
import os,sys,mmap,ctypes,threading,random
fd=os.open(sys.argv[1],os.O_RDWR|os.O_DIRECT); m=mmap.mmap(-1,4096); stop=False
def scribble():
    i=0
    while not stop:
        m[(i*64)%4096]=i&255; i+=1
t=threading.Thread(target=scribble); t.start()
N=1500
for b in range(N): os.pwrite(fd,m,b*4096)
stop=True; t.join(); os.fsync(fd)
P
cat > c.py <<'P'
import os,sys,mmap
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECT); m=mmap.mmap(-1,4096); bad=0
for b in range(1500):
    try: os.preadv(fd,[m],b*4096)
    except OSError: bad+=1
print("blocks that can't be read afterwards:",bad,"of 1500")
P
for m in journal bitmap none; do F=""; [ $m = bitmap ] && F="--integrity-bitmap-mode"; [ $m = none ] && F="--integrity-no-journal"
dd if=/dev/zero of=/dev/vdb bs=1M count=8 2>/dev/null
integritysetup -q format /dev/vdb --data-device /dev/vda --integrity crc32c --tag-size 4 --sector-size 4096 --no-wipe $F; integritysetup open /dev/vdb i --data-device /dev/vda --integrity crc32c $F
say "mode $m"; python3 s.py /dev/mapper/i; dmsetup suspend i; dmsetup resume i; python3 c.py /dev/mapper/i; mism i; integritysetup close i; done
