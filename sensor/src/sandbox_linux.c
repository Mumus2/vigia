/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "sandbox.h"

#include <errno.h>
#include <grp.h>
#include <seccomp.h>
#include <sys/prctl.h>
#include <unistd.h>

int sandbox_drop_privileges(uid_t uid, gid_t gid)
{
    if (uid == 0 || gid == 0) {
        errno = EINVAL;
        return -1;
    }

    /* Prevent regaining privileges via setuid binaries after we drop. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;

    /* Drop every supplementary group before changing gid/uid. */
    if (setgroups(0, NULL) != 0)
        return -1;
    if (setgid(gid) != 0)
        return -1;
    if (setuid(uid) != 0)
        return -1;

    /* Defence in depth: verify we cannot restore the old identities. */
    if (setuid(0) == 0) /* must FAIL */
        _exit(111);

    return 0;
}

int sandbox_install_seccomp(void)
{
    /* Default action: kill the thread with SIGSYS on any non-listed syscall.
     * SCMP_ACT_KILL_PROCESS would be stricter but is kernel-version dependent;
     * KILL (thread) is enough for this single-threaded daemon. */
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
    if (!ctx)
        return -1;

    /* The minimal set the receive loop and its logging need. Deliberately tiny
     * — the parser is the attack surface, so a post-exploitation payload has
     * almost no syscalls to work with. */
    int allow[] = {
        SCMP_SYS(recvfrom),  /* read packets from the open AF_PACKET socket */
        SCMP_SYS(read),      /* stdin/eventfd style reads if used */
        SCMP_SYS(write),     /* emit observations/alerts */
        SCMP_SYS(close),
        SCMP_SYS(exit),
        SCMP_SYS(exit_group),
        SCMP_SYS(rt_sigreturn),
        SCMP_SYS(nanosleep),
        SCMP_SYS(clock_nanosleep),
        SCMP_SYS(brk),       /* glibc allocator growth */
    };

    for (size_t i = 0; i < sizeof(allow) / sizeof(allow[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow[i], 0) != 0) {
            seccomp_release(ctx);
            return -1;
        }
    }

    int rc = seccomp_load(ctx);
    seccomp_release(ctx);
    return rc == 0 ? 0 : -1;
}
