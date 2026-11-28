/* SPDX-License-Identifier: Apache-2.0 */
/*
 * vigia-sensor — passive OSPF sensor.
 *
 * Lifecycle (Linux):
 *   1. Open AF_PACKET socket + in-kernel BPF filter (needs CAP_NET_RAW).
 *   2. Install signal handlers (before the sandbox, so rt_sigaction is used
 *      while still allowed).
 *   3. Drop root and all capabilities to an unprivileged uid/gid.
 *   4. Lock into the seccomp-bpf allow-list.
 *   5. Receive loop: parse, update LSDB, emit NDJSON observations/events to
 *      stdout for the collector to ingest.
 *
 * Wall-clock timestamping and persistence are the collector's job; the sensor
 * emits a monotonic logical counter so it needs no clock syscall inside the
 * sandbox.
 */
#define _GNU_SOURCE
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "capture.h"
#include "fletcher.h"
#include "lsdb.h"
#include "ospf.h"
#include "parse.h"
#include "sandbox.h"
#include "sha256.h"

static volatile int g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

typedef struct {
    lsdb *db;
    uint64_t counter;
} sensor_ctx;

static void fmt_ipv4_be(uint32_t be, char *out, size_t cap)
{
    const uint8_t *b = (const uint8_t *)&be;
    snprintf(out, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* OSPF IDs are 32-bit values conventionally written as dotted quads, in host
 * byte order as stored by the parser. */
static void fmt_id(uint32_t id, char *out, size_t cap)
{
    snprintf(out, cap, "%u.%u.%u.%u", (id >> 24) & 0xff, (id >> 16) & 0xff,
             (id >> 8) & 0xff, id & 0xff);
}

static void emit(const char *s, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(STDOUT_FILENO, s + off, len - off);
        if (w <= 0)
            return; /* stdout gone; nothing we can safely do under seccomp */
        off += (size_t)w;
    }
}

static void hex32(const uint8_t *d, char out[65])
{
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = H[d[i] >> 4];
        out[i * 2 + 1] = H[d[i] & 0xf];
    }
    out[64] = 0;
}

static void emit_lsa(sensor_ctx *ctx, const ospf_lsa *lsa, uint32_t src,
                     uint32_t area, uint32_t events, int cksum_ok)
{
    char srcs[16], lsids[16], advs[16], areas[16], dighex[65];
    uint8_t dig[32];
    sha256(lsa->raw + OSPF_LSA_OFF_OPTIONS,
           lsa->raw_len - OSPF_LSA_OFF_OPTIONS, dig);
    hex32(dig, dighex);
    fmt_ipv4_be(src, srcs, sizeof srcs);
    fmt_id(lsa->link_state_id, lsids, sizeof lsids);
    fmt_id(lsa->adv_router, advs, sizeof advs);
    fmt_id(area, areas, sizeof areas);

    char line[512];
    int n = snprintf(
        line, sizeof line,
        "{\"t\":%llu,\"src\":\"%s\",\"area\":\"%s\",\"lsa_type\":%u,"
        "\"lsid\":\"%s\",\"adv\":\"%s\",\"seq\":%d,\"age\":%u,"
        "\"cksum\":%u,\"cksum_ok\":%s,\"digest\":\"%s\",\"events\":%u}\n",
        (unsigned long long)ctx->counter, srcs, areas, lsa->type, lsids, advs,
        lsa->seq, lsa->age, lsa->checksum, cksum_ok ? "true" : "false", dighex,
        events);
    if (n > 0)
        emit(line, (size_t)(n < (int)sizeof line ? n : (int)sizeof line - 1));
}

static void on_packet(const uint8_t *ospf, size_t len, uint32_t src,
                      void *user)
{
    sensor_ctx *ctx = user;
    ctx->counter++;

    ospf_header hdr;
    if (ospf_parse_header(ospf, len, &hdr) != VIGIA_OK)
        return;
    if (hdr.type != OSPF_TYPE_LSUPD)
        return; /* only Link State Updates carry LSAs */

    size_t cursor = 0;
    uint32_t remaining = 0;
    ospf_lsa lsa;
    for (;;) {
        int rc = ospf_lsu_next_lsa(ospf, len, &hdr, &cursor, &remaining, &lsa);
        if (rc != VIGIA_OK)
            break;
        int cksum_ok = fletcher_lsa_verify(lsa.raw, lsa.raw_len);
        uint32_t events = 0;
        lsdb_ingest(ctx->db, &lsa, ctx->counter, &events);
        emit_lsa(ctx, &lsa, src, hdr.area_id, events, cksum_ok);
    }
}

int main(int argc, char **argv)
{
    const char *ifname = NULL;
    unsigned long uid = 65534, gid = 65534; /* nobody/nogroup */
    int opt;
    while ((opt = getopt(argc, argv, "i:u:g:h")) != -1) {
        switch (opt) {
        case 'i': ifname = optarg; break;
        case 'u': uid = strtoul(optarg, NULL, 10); break;
        case 'g': gid = strtoul(optarg, NULL, 10); break;
        default:
            fprintf(stderr,
                    "usage: %s [-i iface] [-u uid] [-g gid]\n"
                    "  Captures OSPF, emits NDJSON observations on stdout.\n",
                    argv[0]);
            return 2;
        }
    }

    int fd = capture_open(ifname);
    if (fd < 0) {
        perror("capture_open (need CAP_NET_RAW / root)");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (geteuid() == 0) {
        if (sandbox_drop_privileges((uid_t)uid, (gid_t)gid) != 0) {
            perror("drop_privileges");
            return 1;
        }
    } else {
        fprintf(stderr, "warning: not root; skipping privilege drop\n");
    }

    sensor_ctx ctx = {.db = lsdb_new(1), .counter = 0};
    if (!ctx.db) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    if (sandbox_install_seccomp() != 0) {
        perror("install_seccomp");
        return 1;
    }

    int rc = capture_loop(fd, on_packet, &ctx, &g_stop);
    /* lsdb_free intentionally skipped: exit reclaims memory and free() may use
     * syscalls outside the allow-list. */
    return rc == 0 ? 0 : 1;
}
