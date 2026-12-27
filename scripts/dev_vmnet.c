/* This Mac's own end of the development cluster's network.
 *
 *   dev_vmnet SOCKET
 *
 * It makes a host-only network with macOS's vmnet framework, on which this
 * Mac is 10.77.0.1/24, and joins it to the switch at SOCKET (dev_switch.py):
 * whole Ethernet frames, each behind its length in four bytes, as qemu's
 * stream netdev sends them. Nothing outside this Mac is on that network, and
 * it has no route out.
 *
 * From macOS 26 any user may make such a network. Before that vmnet asks for
 * root, so dev_cluster.py runs this program, and nothing else, with sudo. It
 * reads no file and takes no other argument, and ends with the switch.
 *
 * dev_cluster.py compiles it with the Command Line Tools' clang:
 *   clang -O2 -Wall -Wextra -Werror -framework vmnet -o dev_vmnet dev_vmnet.c
 */
#include <arpa/inet.h>
#include <Availability.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include <vmnet/vmnet.h>

#define FIRST "10.77.0.1"
#define LAST "10.77.0.254"
#define MASK "255.255.255.0"
#define BATCH 32

static int sock = -1;
static size_t frame_max;

static void fail(const char *what, vmnet_return_t status) {
    fprintf(stderr, "dev_vmnet: %s: vmnet status %u%s\n", what, status,
            geteuid() != 0 && (status == VMNET_FAILURE || status == VMNET_NOT_AUTHORIZED)
                ? " (before macOS 26 this needs root)" : "");
    exit(1);
}

static void write_all(const uint8_t *data, size_t left) {
    while (left > 0) {
        ssize_t n = write(sock, data, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) exit(0); /* the switch is gone */
        data += n;
        left -= (size_t)n;
    }
}

static int read_all(uint8_t *data, size_t left) {
    while (left > 0) {
        ssize_t n = read(sock, data, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        data += n;
        left -= (size_t)n;
    }
    return 1;
}

/* Every frame that waits, from this Mac to the switch. */
static void drain(interface_ref iface) {
    static uint8_t *buffers;
    if (!buffers && !(buffers = calloc(BATCH, 4 + frame_max))) exit(1);
    for (;;) {
        struct vmpktdesc packets[BATCH];
        struct iovec iov[BATCH];
        int count = BATCH;
        for (int i = 0; i < BATCH; i++) {
            iov[i] = (struct iovec){buffers + (size_t)i * (4 + frame_max) + 4, frame_max};
            packets[i] = (struct vmpktdesc){frame_max, &iov[i], 1, 0};
        }
        vmnet_return_t status = vmnet_read(iface, packets, &count);
        if (status != VMNET_SUCCESS) fail("read", status);
        if (count <= 0) return;
        for (int i = 0; i < count; i++) {
            uint8_t *at = (uint8_t *)iov[i].iov_base - 4;
            uint32_t length = htonl((uint32_t)packets[i].vm_pkt_size);
            memcpy(at, &length, 4);
            write_all(at, 4 + packets[i].vm_pkt_size);
        }
    }
}

static interface_ref start(dispatch_queue_t queue) {
    __block vmnet_return_t came = VMNET_FAILURE;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    vmnet_start_interface_completion_handler_t started = ^(vmnet_return_t status, xpc_object_t params) {
        came = status;
        if (status == VMNET_SUCCESS) frame_max = xpc_dictionary_get_uint64(params, vmnet_max_packet_size_key);
        dispatch_semaphore_signal(done);
    };
    interface_ref iface = NULL;
    xpc_object_t desc = xpc_dictionary_create(NULL, NULL, 0);
#if defined(__MAC_26_0) && __MAC_OS_X_VERSION_MAX_ALLOWED >= __MAC_26_0
    if (__builtin_available(macOS 26.0, *)) {
        vmnet_return_t status = VMNET_SUCCESS;
        vmnet_network_configuration_ref config = vmnet_network_configuration_create(VMNET_HOST_MODE, &status);
        if (!config) fail("network configuration", status);
        struct in_addr subnet, mask;
        inet_pton(AF_INET, FIRST, &subnet);
        inet_pton(AF_INET, MASK, &mask);
        status = vmnet_network_configuration_set_ipv4_subnet(config, &subnet, &mask);
        if (status != VMNET_SUCCESS) fail("subnet " FIRST, status);
        vmnet_network_configuration_disable_dhcp(config); /* the switch answers it */
        vmnet_network_ref network = vmnet_network_create(config, &status);
        if (!network) fail("network", status);
        iface = vmnet_interface_start_with_network(network, desc, queue, started);
    } else
#endif
    {
        xpc_dictionary_set_uint64(desc, vmnet_operation_mode_key, VMNET_HOST_MODE);
        xpc_dictionary_set_string(desc, vmnet_start_address_key, FIRST);
        xpc_dictionary_set_string(desc, vmnet_end_address_key, LAST);
        xpc_dictionary_set_string(desc, vmnet_subnet_mask_key, MASK);
        iface = vmnet_start_interface(desc, queue, started);
    }
    if (!iface) fail("interface", came);
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    if (came != VMNET_SUCCESS) fail("interface", came);
    return iface;
}

static void stop(interface_ref iface) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    vmnet_stop_interface(iface, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^(vmnet_return_t status) {
        (void)status;
        dispatch_semaphore_signal(done);
    });
    dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
}

int main(int argc, char **argv) {
    struct sockaddr_un to = {.sun_family = AF_UNIX};
    if (argc != 2 || strlen(argv[1]) >= sizeof to.sun_path) {
        fprintf(stderr, "usage: dev_vmnet SOCKET\n");
        return 2;
    }
    strcpy(to.sun_path, argv[1]);
    signal(SIGPIPE, SIG_IGN);
    dispatch_queue_t queue = dispatch_queue_create("dev_vmnet", DISPATCH_QUEUE_SERIAL);
    interface_ref iface = start(queue);
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0 || connect(sock, (struct sockaddr *)&to, sizeof to) != 0) {
        perror("dev_vmnet: the switch's socket");
        stop(iface);
        return 1;
    }
    vmnet_interface_set_event_callback(iface, VMNET_INTERFACE_PACKETS_AVAILABLE, queue,
                                       ^(interface_event_t events, xpc_object_t event) {
        (void)events;
        (void)event;
        drain(iface);
    });
    printf("this Mac is %s\n", FIRST);
    fflush(stdout);
    /* Every frame from the switch to this Mac, until the switch ends. */
    uint8_t *frame = malloc(65536);
    uint32_t head;
    while (frame && read_all((uint8_t *)&head, 4)) {
        size_t length = ntohl(head);
        if (length > 65536 || !read_all(frame, length)) break;
        if (length > frame_max) continue;
        struct iovec iov = {frame, length};
        struct vmpktdesc packet = {length, &iov, 1, 0};
        int count = 1;
        vmnet_write(iface, &packet, &count);
    }
    stop(iface);
    return 0;
}
