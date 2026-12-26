// writer: ordered O_DIRECT writes to random slots, each waits for the one before. cloner: FICLONE of the open file while it runs, with no capability.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#define BS 4096
static uint64_t slots; static int src; static volatile int stop; static volatile uint64_t done; static double worst;
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static uint64_t slot(uint64_t n){n*=0x9E3779B97F4A7C15ull;n^=n>>31;return n%slots;}
static void*w(void*_){uint64_t*b;posix_memalign((void**)&b,BS,BS);uint64_t n=0;double last=now();
 while(!stop){n++;for(int i=0;i<BS/8;i++)b[i]=n;if(pwrite(src,b,BS,slot(n)*BS)!=BS){perror("pwrite");exit(1);}done=n;double t=now();if(t-last>worst)worst=t-last;last=t;}return 0;}
int main(int c,char**v){int rounds=atoi(v[2]);double gap=atof(v[3]);
 src=open(v[1],O_RDWR|O_DIRECT);slots=lseek(src,0,SEEK_END)/BS;printf("uid %d, %llu slots\n",getuid(),(unsigned long long)slots);
 uint64_t*last=calloc(slots,8),*b;posix_memalign((void**)&b,BS,1<<20);pthread_t t;pthread_create(&t,0,w,0);int bad=0;
 for(int r=0;r<rounds;r++){usleep(gap*1e6);char p[256];sprintf(p,"%s.snap%d",v[1],r);int d=open(p,O_RDWR|O_CREAT|O_TRUNC,0600);worst=0;uint64_t lo=done;double a=now();
  if(ioctl(d,FICLONE,src)){printf("FICLONE: %s\n",strerror(errno));return 1;}double e=now()-a;uint64_t hi=done+1;usleep(20000);double wst=worst;
  // which prefix does the clone hold? every slot must hold the newest write <= N for one N in lo..hi
  uint64_t max=0;int f=open(p,O_RDONLY);char*buf=(char*)b;uint64_t*got=calloc(slots,8);
  for(uint64_t s=0;s<slots;){ssize_t k=pread(f,buf,1<<20,s*BS);for(ssize_t o=0;o<k;o+=BS,s++){uint64_t x=*(uint64_t*)(buf+o),y=*(uint64_t*)(buf+o+BS-8);if(x!=y)bad++;got[s]=x;if(x>max)max=x;}}
  memset(last,0,slots*8);for(uint64_t n=1;n<=max;n++)last[slot(n)]=n;int miss=0;for(uint64_t s=0;s<slots;s++)if(got[s]!=last[s])miss++;
  int ok=!miss&&max>=lo&&max<=hi;if(!ok)bad++;printf("round %d: clone %.1f ms, longest write wait %.1f ms, holds writes 1..%llu exactly: %s\n",r,e*1e3,wst*1e3,(unsigned long long)max,ok?"yes":"NO");free(got);close(f);close(d);}
 stop=1;pthread_join(t,0);printf("%s\n",bad?"BAD":"all consistent");return bad;}
