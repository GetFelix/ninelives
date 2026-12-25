import json
import os

import empty_xfs as t

f=os.open('d',os.O_RDWR); size=os.lseek(f,0,2)
if size<3<<30:
    for o in range(0,size,1<<20): os.pwrite(f,os.urandom(1<<20)[:max(0,size-o)],o)
else:
    k=max(x for x in range(29,43) if 1<<x<=size); m=json.load(open(f'tpl/{k}.json')); ag=(1<<k)//4
    for a,c in m['zero']:
        for o in range(a,a+c,256): os.pwrite(f,os.urandom(4096*min(256,a+c-o)),o*4096)
    for i in range(4): os.pwrite(f,os.urandom(4<<20),i*ag)
    for b in m['blocks']: os.pwrite(f,os.urandom(4096),b*4096)
os.pwrite(f,t.MARK,0)
