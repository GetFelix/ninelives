#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
OPT="--data-device /dev/vda --integrity crc32c --integrity-bitmap-mode"
for SS in 512 4096; do
say "XFS made with $SS byte sectors, with data"
mkfs.xfs -q -f -s size=$SS /dev/vda || exit 1; mkdir -p /mnt; mount -t xfs /dev/vda /mnt || exit 1
dd if=/dev/urandom of=/mnt/disk1 bs=1M count=200 2>/dev/null; H=$(sha256sum < /mnt/disk1); umount /mnt
dd if=/dev/zero of=/dev/vdb bs=1M count=8 2>/dev/null
T0=$(date +%s); integritysetup -q format /dev/vdb $OPT --tag-size 4 --sector-size 4096 --no-wipe
integritysetup open /dev/vdb i $OPT --integrity-recalculate || exit 1
mount -t xfs /dev/mapper/i /mnt && echo "mounts while the checksums are being made" && break
integritysetup close i
done
mism i
[ "$H" = "$(sha256sum < /mnt/disk1)" ] && echo "file as before"
dd if=/dev/urandom of=/mnt/disk2 bs=1M count=50 conv=fsync 2>/dev/null; H2=$(sha256sum < /mnt/disk2)
SZ=$(blockdev --getsz /dev/mapper/i); for k in $(seq 150); do set -- $(dmsetup status i); [ "$6" = "-" -o "$6" = "$SZ" ] && break; sleep 1; done; echo "whole disk in $(( $(date +%s)-T0 )) s (emulated CPU)"; mism i
drop; [ "$H" = "$(sha256sum < /mnt/disk1)" ] && [ "$H2" = "$(sha256sum < /mnt/disk2)" ] && echo "both files right, every block checked"; mism i
say "instant snapshot on top, then one sector damaged"
xfs_io -f -c "reflink /mnt/disk1" /mnt/snap >/dev/null && echo cloned; cp /mnt/disk1 /mnt/copy; sync
B=$(filefrag -v /mnt/disk1 | awk '$1=="0:"{gsub(/\./,"",$4);print $4}'); echo "first block of disk1 on the device: $B"
hurt /dev/vda $B; drop
for f in disk1 snap copy; do printf "%s: " $f; dd if=/mnt/$f of=/dev/null bs=4k count=1 2>&1 | grep -E "rror|nvalid|copied|out" | head -1 | cut -c1-90; done; mism i
dmesg | tail -3
umount /mnt; integritysetup close i
integritysetup open /dev/vdb i $OPT && mount -t xfs /dev/mapper/i /mnt && echo "opens and mounts again after a clean stop"; mism i
umount /mnt; integritysetup close i
