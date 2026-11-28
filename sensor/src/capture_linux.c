/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "capture.h"

#if defined(__linux__)

#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ospf.h"

/*
 * Classic BPF program, evaluated in the kernel against each frame delivered to
 * an AF_PACKET SOCK_DGRAM socket (data starts at the IPv4 header). It accepts
 * only IPv4 packets whose protocol field (offset 9) is 89 (OSPF); everything
 * else is dropped before it ever reaches user space. This both cuts cost and
 * shrinks the attack surface of the user-space parser.
 */
static struct sock_filter g_ospf_filter[] = {
    BPF_STMT(BPF_LD + BPF_B + BPF_ABS, 9),        /* A = ip.protocol */
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, OSPF_IP_PROTO, 0, 1),
    BPF_STMT(BPF_RET + BPF_K, 0x40000),           /* accept (<=256 KiB) */
    BPF_STMT(BPF_RET + BPF_K, 0),                 /* drop */
};

int capture_open(const char *ifname)
{
    int fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    if (fd < 0)
        return -1;

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(g_ospf_filter) /
                                sizeof(g_ospf_filter[0])),
        .filter = g_ospf_filter,
    };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) != 0)
        goto fail;

    if (ifname != NULL) {
        unsigned idx = if_nametoindex(ifname);
        if (idx == 0)
            goto fail;
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_IP);
        sll.sll_ifindex = (int)idx;
        if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0)
            goto fail;
    }

    return fd;

fail: {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
}
}

int capture_loop(int fd, capture_cb cb, void *user, volatile int *stop)
{
    /* Max IPv4 datagram. Stack-allocated; no heap in the hot path. */
    static uint8_t buf[65536];

    while (stop == NULL || *stop == 0) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if ((size_t)n < 20) /* smaller than a minimal IPv4 header */
            continue;

        /* Parse just enough of the IPv4 header to locate the OSPF payload.
         * Every field access is bounds-checked against n. */
        uint8_t ihl = (uint8_t)((buf[0] & 0x0f) * 4);
        if (buf[0] >> 4 != 4)       /* not IPv4 */
            continue;
        if (ihl < 20 || (size_t)ihl > (size_t)n)
            continue;
        if (buf[9] != OSPF_IP_PROTO) /* belt-and-braces vs. the kernel filter */
            continue;

        uint32_t src;
        memcpy(&src, buf + 12, 4); /* source IPv4, network byte order */

        const uint8_t *ospf = buf + ihl;
        size_t ospf_len = (size_t)n - ihl;
        if (cb != NULL)
            cb(ospf, ospf_len, src, user);
    }
    return 0;
}

#endif /* __linux__ */
