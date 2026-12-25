#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
. ./lib.sh
export DM_DISABLE_UDEV=1
K=$(printf '%064d' 1); DS=$(blockdev --getsz /dev/vda); BS="meta_device:/dev/vdb block_size:4096 interleave_sectors:1"
dd if=/dev/zero of=/dev/vdb bs=1M count=16 2>/dev/null
T="0 $DS integrity /dev/vda 0 32 B 5 $BS internal_hash:hmac(sha256):$K fix_hmac"
say "keyed checksums with the bitmap"; dmsetup create i --table "$T" || exit 1
w /dev/mapper/i 100 A; w /dev/mapper/i 200000 B; dd if=/dev/vdb of=/tmp/dirty bs=1M count=16 iflag=direct 2>/dev/null
dmsetup remove i; w /dev/vda 100 X; dmsetup create i --table "$T"; echo -n "changed offline after a clean stop:  "; r /dev/mapper/i 100; w /dev/mapper/i 100 A; dmsetup remove i
w /dev/vda 100 X; dd if=/tmp/dirty of=/dev/vdb bs=1M conv=notrunc 2>/dev/null; dmsetup create i --table "$T" && sleep 5; dmsetup status i; echo -n "changed offline, bitmap marked dirty: "; r /dev/mapper/i 100; dmsetup remove i
say "encryption above the bitmap: a program that changes its buffer while it is written"
cp sloppy.sh /tmp/x; sed -n "/^cat > s.py/,/^P$/p;/^cat > c.py/,/^P$/p" sloppy.sh > mk.sh; bash mk.sh
dd if=/dev/zero of=/dev/vdb bs=1M count=16 2>/dev/null; dmsetup create i --table "$T"; dmsetup create c --table "0 $DS crypt aes-xts-plain64 $K 0 /dev/mapper/i 0 1 sector_size:4096"
python3 s.py /dev/mapper/c; dmsetup suspend c; dmsetup resume c; python3 c.py /dev/mapper/c; mism i; dmsetup remove c; dmsetup remove i
say "authenticated encryption (AES-GCM) with a power-safe journal"; dd if=/dev/zero of=/dev/vdb bs=1M count=16 2>/dev/null
dmsetup create i --table "0 $DS integrity /dev/vda 0 28 J 3 $BS"; dmsetup create c --table "0 $DS crypt capi:gcm(aes)-random $K 0 /dev/mapper/i 0 2 integrity:28:aead sector_size:4096"
w /dev/mapper/c 100 A; dmsetup suspend i; dmsetup resume i; hurt /dev/vda 100; r /dev/mapper/c 100; python3 s.py /dev/mapper/c;  python3 c.py /dev/mapper/c
dmsetup remove c; dmsetup remove i
say "bitmap mode with tags from the encryption"; dd if=/dev/zero of=/dev/vdb bs=1M count=16 2>/dev/null; dmsetup create i --table "0 $DS integrity /dev/vda 0 28 B 3 $BS"; dmesg | tail -2
