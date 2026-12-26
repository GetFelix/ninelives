#!/bin/sh
# As root, in this folder, after "empty_xfs.py build tpl" with tpl on a tmpfs.
# shellcheck disable=SC2086,SC2015
mkdir -p m
for S in 700M 20G 900G 3900G 14T; do rm -f d; truncate -s $S d 2>/dev/null || { echo "no $S"; continue; }; python3 junk.py
echo "== $S"; for c in 0 1 20 60; do python3 empty_xfs.py apply tpl d $c; done; python3 empty_xfs.py apply tpl d; python3 empty_xfs.py apply tpl d
timeout 60 xfs_repair -n -f d >r.out 2>&1; echo "xfs_repair -n: $?"; L=$(losetup -f --show d); mount -t xfs -o nosuid,nodev,noexec $L m && { xfs_growfs m >/dev/null; xfs_info m | grep -E "agcount" ; df -h m | tail -1; dd if=/dev/urandom of=m/a bs=1M count=50 2>/dev/null; cp --reflink=always m/a m/b && echo cloned; umount m; }; timeout 100 xfs_repair -n $L >r.out 2>&1; echo "after growing, xfs_repair -n: $?"; losetup -d $L; done
