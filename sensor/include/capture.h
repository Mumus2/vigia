/* SPDX-License-Identifier: Apache-2.0 */
/*
 * capture.h — passive OSPF capture over AF_PACKET with an in-kernel classic
 * BPF filter (Linux only).
 */
#ifndef VIGIA_CAPTURE_H
#define VIGIA_CAPTURE_H

#include <stddef.h>
#include <stdint.h>

#include "lsdb.h"

/* Open an AF_PACKET SOCK_DGRAM socket bound to IPv4, attach a classic BPF
 * program that accepts only IP protocol 89 (OSPF) in the kernel, and (if
 * `ifname` is non-NULL) bind to that interface. Requires CAP_NET_RAW.
 * Returns the socket fd, or -1 on error (errno set). */
int capture_open(const char *ifname);

/* Callback invoked for each accepted OSPF packet after IP-header stripping.
 * `ospf` points at the OSPF common header; `len` is the captured OSPF length.
 * `src` is the IPv4 source address (network byte order). */
typedef void (*capture_cb)(const uint8_t *ospf, size_t len, uint32_t src,
                           void *user);

/* Receive loop. Reads from `fd`, strips the IPv4 header, and calls `cb` for
 * each OSPF packet. Runs until `*stop` becomes non-zero or a fatal error.
 * Only uses syscalls permitted by the seccomp allow-list. Returns 0 on a
 * clean stop, -1 on a fatal receive error. */
int capture_loop(int fd, capture_cb cb, void *user, volatile int *stop);

#endif /* VIGIA_CAPTURE_H */
