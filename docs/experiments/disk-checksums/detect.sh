#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
say "plain disk"; w /dev/vda 100 A; hurt /dev/vda 100; r /dev/vda 100
for m in journal bitmap none; do
 dd if=/dev/zero of=/dev/vdb bs=1M count=8 2>/dev/null
 F=""; O=""; [ $m = bitmap ] && O="--integrity-bitmap-mode"; [ $m = none ] && O="--integrity-no-journal"
 integritysetup -q format /dev/vdb --data-device /dev/vda --integrity crc32c --tag-size 4 --sector-size 4096 --no-wipe $O 2>&1 | grep -v "^$"
 integritysetup open /dev/vdb i --data-device /dev/vda --integrity crc32c $O || exit 1
 say "mode $m"; dmsetup table i | cut -c1-200
 w /dev/mapper/i 100 A; w /dev/mapper/i 101 B; w /dev/mapper/i 102 C
 sync; dmsetup suspend i; dmsetup resume i
 r /dev/mapper/i 100
 say "one sector damaged on the disk"; hurt /dev/vda 100; r /dev/mapper/i 100; mism i
 say "a write that landed in the wrong place (B's bytes over C)"; w /dev/vda 102 B; r /dev/mapper/i 102
 say "a write the disk said it made and lost (old bytes back)"; w /dev/mapper/i 101 N; dmsetup suspend i; dmsetup resume i; r /dev/mapper/i 101; w /dev/vda 101 B; r /dev/mapper/i 101; mism i
 say "written again: good again"; w /dev/mapper/i 100 Z; r /dev/mapper/i 100
 integritysetup close i
done
