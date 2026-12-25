#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
export DM_DISABLE_UDEV=1
SZ=$(blockdev --getsz /dev/vda); MS=2097152; DS=$((SZ-MS))
dmsetup create data --table "0 $DS linear /dev/vda 0"; dmsetup create meta --table "0 $MS linear /dev/vda $DS"
for c in "D 128" "B 128" "B 8" "J 8"; do set -- $c; dd if=/dev/zero of=/dev/mapper/meta bs=1M count=600 2>/dev/null; sync
 dmsetup create i --table "0 $DS integrity /dev/mapper/data 0 4 $1 5 meta_device:/dev/mapper/meta block_size:4096 interleave_sectors:1 buffer_sectors:$2 internal_hash:crc32c"
 for f in "--iodepth=32 --ioengine=libaio" "--fsync=1 --ioengine=psync"; do
 a=$(awk '{print $7}' /sys/block/vda/stat); r=$(awk '{print $3}' /sys/block/vda/stat)
 O=$(fio --name=x --filename=/dev/mapper/i --direct=1 --rw=randwrite --bs=4k --size=180G --norandommap --randrepeat=0 $f --time_based --runtime=25 --end_fsync=1 --output-format=terse --terse-version=3 | grep '^3;')
 b=$(awk '{print $7}' /sys/block/vda/stat); q=$(awk '{print $3}' /sys/block/vda/stat)
 echo "mode $1 buffer $2 [$f] $(echo "$O" | awk -F'\;' -v s=$((b-a)) -v rr=$((q-r)) '{printf "%d/s, disk got %.1fx, and read %.1fx", $49, s/2/$47, rr/2/$47}')"; done
 dmsetup remove i; done
