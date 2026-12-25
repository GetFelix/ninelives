#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
# run.sh <test> <arg> <disk>...   disks appear as vda, vdb.. in order; the tests are on the last one
T=$1; A=$2; shift 2; cd "$(dirname "$0")" || exit 1; S=$(mktemp -d); tar cf $S/s.tar ./*.sh; truncate -s %1M $S/s.tar
D=""; for d in "$@"; do D="$D -drive file=${d%%,*},format=raw,if=virtio,cache=${CACHE:-writeback}$( [[ $d == *,* ]] && echo ,${d#*,})"; done
exec timeout ${TMO:-900} qemu-system-x86_64 -accel tcg,thread=multi -cpu max -smp 4 -m 3072 -kernel "${KERNEL:?the kernel to boot}" -initrd init.gz -append "console=ttyS0 quiet panic=-1 t=$T a=$A" -nographic -no-reboot $D -drive file=$S/s.tar,format=raw,if=virtio $EXTRA
