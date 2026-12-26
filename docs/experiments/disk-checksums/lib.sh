#!/bin/bash
# A probe, run by hand: device and option lists are split into words on purpose.
# shellcheck disable=SC1091,SC2002,SC2015,SC2034,SC2046,SC2086,SC2162,SC2166
say(){ echo ">> $*"; }
drop(){ sync; echo 3 > /proc/sys/vm/drop_caches; }
mism(){ dmsetup status $1 | awk '{print "mismatches="$4, "recalc="$6}'; }
w(){ # w dev block char : one 4 KiB block
 python3 - "$1" "$2" "$3" <<'P'
import os,sys,mmap
fd=os.open(sys.argv[1],os.O_RDWR|os.O_DIRECT); m=mmap.mmap(-1,4096); m.write(sys.argv[3].encode()*4096); os.pwrite(fd,m,int(sys.argv[2])*4096); os.fsync(fd)
P
}
r(){ python3 - "$1" "$2" <<'P'
import os,sys,mmap
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECT); m=mmap.mmap(-1,4096)
try:
    os.preadv(fd,[m],int(sys.argv[2])*4096); b=bytes(m); s=set(b); print("read block",sys.argv[2],"->",chr(b[0]) if len(s)==1 else "WRONG BYTES, no error")
except OSError as e: print("read block",sys.argv[2],"->",e.strerror)
P
}
hurt(){ dd if=/dev/urandom of=$1 bs=512 seek=$(($2*8+1)) count=1 conv=notrunc oflag=direct 2>/dev/null; }
