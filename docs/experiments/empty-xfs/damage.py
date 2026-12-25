import os

import empty_xfs as t

os.system("rm -f d; truncate -s 20G d"); f=os.open('d',os.O_RDWR); os.pwrite(f,t.MARK,0); os.system("python3 empty_xfs.py apply tpl d")
g=os.pread(f,4096,0); seen={}
for o in range(4096):
    os.pwrite(f,bytes([g[o]^1]),o); s=t.state(f); seen[s]=seen.get(s,0)+1; os.pwrite(f,g[o:o+1],o)
print("one bit changed in each of 4096 bytes of the superblock:",seen)
for n,b in (("zeros",bytes(4096)),("half of the first sector gone",bytes(256)+g[256:]),("marker with one byte changed",t.MARK.replace(b"v1",b"v2")+g[512:])): os.pwrite(f,b,0); print(n,"->",t.state(f))
