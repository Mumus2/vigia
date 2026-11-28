/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sandbox.h — privilege drop and seccomp-bpf confinement (Linux only).
 *
 * The sensor needs CAP_NET_RAW only to open the AF_PACKET socket. Once the
 * socket and the in-kernel BPF filter are in place, it needs nothing else, so
 * we shed root and all capabilities and then lock the process into a seccomp
 * allow-list. If the parser is ever exploited, the attacker lands in a process
 * that can essentially only recvfrom() the already-open socket and write() its
 * outputs.
 */
#ifndef VIGIA_SANDBOX_H
#define VIGIA_SANDBOX_H

#include <sys/types.h>

/* Drop supplementary groups, setgid, setuid to (uid,gid), and set
 * NO_NEW_PRIVS. Must be called while still privileged and AFTER the socket is
 * open. Returns 0 on success, -1 on failure (errno set). A uid/gid of 0 is
 * rejected — refusing to "drop" to root is intentional. */
int sandbox_drop_privileges(uid_t uid, gid_t gid);

/* Install the seccomp-bpf allow-list. After this call the process may only
 * issue the whitelisted syscalls; anything else is killed with SIGSYS.
 * Returns 0 on success, -1 on failure. */
int sandbox_install_seccomp(void);

#endif /* VIGIA_SANDBOX_H */
