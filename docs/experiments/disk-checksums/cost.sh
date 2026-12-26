#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
export DM_DISABLE_UDEV=1
SZ=$(blockdev --getsz /dev/vda); MS=131072; DS=$((SZ-MS))
dmsetup create data --table "0 $DS linear /dev/vda 0"; dmsetup create meta --table "0 $MS linear /dev/vda $DS"
K=$(printf '%064d' 1); 
mk(){ dd if=/dev/zero of=/dev/mapper/meta bs=1M count=64 oflag=direct 2>/dev/null; sync
 BS="meta_device:/dev/mapper/meta block_size:4096 interleave_sectors:1"
 case $1 in
 plain) DEV=/dev/mapper/data;;
 J|B|D) T="$1 5 $BS internal_hash:crc32c recalculate"; dmsetup create i --table "0 $DS integrity /dev/mapper/data 0 4 $T" || return 1; DEV=/dev/mapper/i;;
 aeadJ|aeadD) m=${1#aead}; dmsetup create i --table "0 $DS integrity /dev/mapper/data 0 28 $m 3 $BS" || return 1
   dmsetup create c --table "0 $DS crypt capi:gcm(aes)-random $K 0 /dev/mapper/i 0 2 integrity:28:aead sector_size:4096" || return 1; DEV=/dev/mapper/c;;
 xtsB|xtsJ) m=${1#xts}; dmsetup create i --table "0 $DS integrity /dev/mapper/data 0 32 $m 6 $BS internal_hash:hmac(sha256):$K fix_hmac allow_discards" || return 1
   blkdiscard /dev/mapper/i || echo "no discard"
   dmsetup create c --table "0 $DS crypt aes-xts-plain64 $K 0 /dev/mapper/i 0 1 sector_size:4096" || return 1; DEV=/dev/mapper/c;;
 esac; }
rmv(){ dmsetup remove c 2>/dev/null; dmsetup remove i 2>/dev/null; }
st(){ awk '{print $1,$3,$5,$7}' /sys/block/vda/stat; }
job(){ n=$1; shift; set -- $(st) "$@"; a=$3; b=$4; shift 4; O=$(fio --name=x --filename=$DEV --direct=1 --ioengine=psync --output-format=terse --terse-version=3 --size=256M --randrepeat=1 "$@" 2>&1 | grep '^3;' | head -1); set -- $(st)
 python3 - "$n" "$O" $(( $4-b )) $(( $3-a )) <<'P'
import sys
n,o,s,i=sys.argv[1:]; f=o.split(';'); rk=int(f[5]); rb=int(f[6]); ri=int(f[7]); wk=int(f[46]); wb=int(f[47]); wi=int(f[48])
print(f"   {n:26s} read {rb/1024:7.1f} MB/s {ri:6d}/s   write {wb/1024:7.1f} MB/s {wi:6d}/s   written {wk/1024:6.1f} MiB, disk got {int(s)/2048:6.1f} MiB"+(f" ({int(s)/2/wk:.2f}x)" if wk else ""))
P
}
for m in ${MODES:-plain J B D aeadJ aeadD xtsB xtsJ}; do echo ">> $m"; mk $m || { rmv; continue; }
 dd if=/dev/urandom of=$DEV bs=1M count=256 oflag=direct 2>/dev/null; sync
 while [ -e /dev/mapper/i ] && set -- $(dmsetup status i) && [ "$6" != "-" -a "$6" != "$DS" ]; do sleep 1; done
 job "1 MiB in order" --rw=write --bs=1M --end_fsync=1
 job "4 KiB at random" --rw=randwrite --bs=4k --ioengine=libaio --iodepth=32 --time_based --runtime=12 --end_fsync=1
 job "4 KiB, each made safe" --rw=randwrite --bs=4k --fsync=1 --time_based --runtime=12
 echo 3 > /proc/sys/vm/drop_caches
 job "read 1 MiB in order" --rw=read --bs=1M
 job "read 4 KiB at random" --rw=randread --bs=4k --ioengine=libaio --iodepth=32 --time_based --runtime=8
 [ -e /dev/mapper/i ] && mism i; rmv; done
