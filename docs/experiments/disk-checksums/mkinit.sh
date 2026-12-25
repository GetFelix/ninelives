#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
# root filesystem with the tools and their libraries, as an initramfs
set -e
R=$1; mkdir -p $R/{bin,dev,proc,sys,tmp,mnt,run,etc,lib64,usr/bin,run/cryptsetup,run/mdadm}
cp /usr/bin/busybox $R/bin/; for a in $(/usr/bin/busybox --list | grep -vx busybox); do ln -sf busybox $R/bin/$a 2>/dev/null || true; done
add(){ for b in "$@"; do p=$(readlink -f $(which $b)); rm -f $R/bin/$b; cp $p $R/bin/$b; ldd $p 2>/dev/null | grep -o '/[^ ]*' | while read l; do mkdir -p $R$(dirname $l); cp -Ln $l $R$l 2>/dev/null||true; done; done; }
add integritysetup cryptsetup dmsetup mkfs.xfs xfs_io fio mdadm python3.12 blkdiscard dd bash xfs_growfs filefrag
mkdir -p $R/usr/lib; cp -r /usr/lib/python3.12 $R/usr/lib/ 2>/dev/null; find $R/usr/lib/python3.12 -name test -prune -o -name __pycache__ -print0 | xargs -0r rm -r 2>/dev/null || true
cp -Ln /lib/x86_64-linux-gnu/libgcc_s.so.1 $R/lib/x86_64-linux-gnu/ 
ln -sf python3.12 $R/bin/python3; ln -s /bin $R/sbin
cat > $R/init <<'I'
#!/bin/bash
export PATH=/bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev; mount -t tmpfs t /tmp
echo 3 > /proc/sys/kernel/printk
for w in $(cat /proc/cmdline); do case $w in t=*) T=${w#t=};; a=*) A=${w#a=};; esac; done
dd if=$(ls /dev/vd? | tail -1) of=/tmp/s.tar bs=1M 2>/dev/null; tar xf /tmp/s.tar -C /tmp
cd /tmp; A=$A bash ./$T.sh $A; echo "== exit $?"
sync; echo o > /proc/sysrq-trigger; sleep 5; poweroff -f
I
chmod +x $R/init; (cd $R; find . | cpio -o -H newc --quiet | gzip -1) > init.gz; ls -la init.gz
