#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
for n in 1 2; do D=/dev/vd$([ $n = 1 ] && echo a || echo c); M=/dev/vd$([ $n = 1 ] && echo b || echo d); dd if=/dev/zero of=$M bs=1M count=8 2>/dev/null
integritysetup -q format $M --data-device $D --integrity crc32c --tag-size 4 --sector-size 4096 --no-wipe --integrity-bitmap-mode; integritysetup open $M i$n --data-device $D --integrity crc32c --integrity-bitmap-mode --integrity-recalculate; done
blockdev --getss /dev/mapper/i1
mdadm --create /dev/md0 --run --assume-clean --metadata=1.2 --level=1 --raid-devices=2 /dev/mapper/i1 /dev/mapper/i2 2>&1 | tail -1
OFF=$(mdadm -E /dev/mapper/i1 | awk '/Data Offset/{print $4/8}'); echo "offset $OFF"
w /dev/md0 500 A; w /dev/md0 501 B; sync
say "with checksums: one copy damaged"; hurt /dev/vda $((OFF+500)); for i in 1 2 3 4; do r /dev/md0 500; done; mism i1; mism i2
say "is the damaged copy repaired?"; dmsetup suspend i1; dmsetup resume i1; r /dev/mapper/i1 $((OFF+500))
cat /proc/mdstat | sed -n 2,3p
mdadm -S /dev/md0 2>/dev/null; integritysetup close i1; integritysetup close i2
say "mirroring alone, no checksums"; mdadm --create /dev/md1 --run --assume-clean --metadata=1.2 --level=1 --raid-devices=2 /dev/vda /dev/vdc 2>&1 | tail -1
OFF=$(mdadm -E /dev/vda | awk '/Data Offset/{print $4/8}'); w /dev/md1 500 A; hurt /dev/vda $((OFF+500)); for i in 1 2 3 4 5 6; do r /dev/md1 500; done
echo check > /sys/block/md1/md/sync_action; sleep 20; echo "check found $(cat /sys/block/md1/md/mismatch_cnt) sectors that differ, not which one is right"
