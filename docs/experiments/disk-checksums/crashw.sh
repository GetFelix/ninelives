#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
export DM_DISABLE_UDEV=1
O="--data-device /dev/vda --integrity crc32c"; case $A in J*) ;; B*) O="$O --integrity-bitmap-mode";; D*) O="$O --integrity-no-journal";; esac
if [ ${A:1} = first ]; then dd if=/dev/zero of=/dev/vdb bs=1M count=8 2>/dev/null; integritysetup -q format /dev/vdb $O --tag-size 4 --sector-size 4096 --no-wipe; integritysetup open /dev/vdb i $O --integrity-recalculate
 mkfs.xfs -q -f -s size=4096 /dev/mapper/i; sleep 12; mism i; mount -t xfs /dev/mapper/i /mnt; dd if=/dev/zero of=/mnt/disk bs=1M count=200 conv=fsync 2>/dev/null
else X=""; [ ${A:0:1} = B ] && X=--integrity-recalculate; integritysetup open /dev/vdb i $O $X || exit; dmesg | grep -i "integrity" | tail -2; mount -t xfs /dev/mapper/i /mnt && echo "mounted" || { echo "FILE SYSTEM DOES NOT MOUNT"; dmesg | tail -4; echo "bad blocks in all:"; python3 - <<'P'
import os,mmap
fd=os.open('/dev/mapper/i',os.O_RDONLY|os.O_DIRECT); n=os.lseek(fd,0,2)//4096; m=mmap.mmap(-1,4096); bad=0
for b in range(n):
    try: os.preadv(fd,[m],b*4096)
    except OSError: bad+=1
print(bad)
P
exit; }
 python3 - <<'P'
import os,mmap
fd=os.open('/mnt/disk',os.O_RDONLY|os.O_DIRECT); m=mmap.mmap(-1,4096); bad=0
for b in range(51200):
    try: os.preadv(fd,[m],b*4096)
    except OSError: bad+=1
print("blocks of the volume that can't be read after the cut:",bad)
P
 mism i; dd if=/dev/zero of=/mnt/disk bs=1M count=200 conv=notrunc,fsync 2>/dev/null
fi
echo READY
fio --name=x --filename=/mnt/disk --direct=1 --rw=randwrite --bs=4k --size=200M --ioengine=libaio --iodepth=16 --fsync=64 --time_based --runtime=300 >/dev/null 2>&1
