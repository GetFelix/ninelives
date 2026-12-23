// The guest: PID 1. Checks the numbered records a former run left on /dev/vda, prints the
// highest, then appends one record at a time, flushing each before it says ACK.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <unistd.h>
#include <stdint.h>
int main(void) {
    mount("dev", "/dev", "devtmpfs", 0, "");
    int c = open("/dev/ttyS0", O_RDWR | O_NOCTTY); dup2(c, 0); dup2(c, 1); setvbuf(stdout, 0, _IONBF, 0);
    int d = open("/dev/vda", O_RDWR | O_DIRECT);
    uint64_t *b; posix_memalign((void **)&b, 4096, 4096);
    if (d < 0) { printf("NODISK\n"); sleep(1); reboot(RB_POWER_OFF); }
    uint64_t n = 0;
    for (;; n++) { if (pread(d, b, 4096, n * 4096) != 4096 || b[0] != n + 1 || b[511] != n + 1) break; }
    printf("FOUND %lu\n", n);
    for (;;) {
        n++; for (int i = 0; i < 512; i++) b[i] = n;
        if (pwrite(d, b, 4096, (n - 1) * 4096) != 4096 || fdatasync(d)) { printf("IOERR %lu\n", n); sleep(1); reboot(RB_POWER_OFF); }
        printf("ACK %lu\n", n); usleep(5000);
    }
}
