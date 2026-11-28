/* SPDX-License-Identifier: Apache-2.0 */
/* Minimal test harness: no external dependencies. Each suite returns the
 * number of failed checks; run_tests.c sums them and sets the exit code. */
#ifndef VIGIA_TEST_H
#define VIGIA_TEST_H

#include <stdio.h>

extern int g_checks;
extern int g_fails;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_fails++;                                                         \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
        }                                                                      \
    } while (0)

#define CHECK_EQ_INT(a, b)                                                     \
    do {                                                                       \
        g_checks++;                                                            \
        long long _a = (long long)(a), _b = (long long)(b);                    \
        if (_a != _b) {                                                        \
            g_fails++;                                                         \
            printf("  FAIL %s:%d: %s (%lld) != %s (%lld)\n", __FILE__,         \
                   __LINE__, #a, _a, #b, _b);                                  \
        }                                                                      \
    } while (0)

int suite_fletcher(void);
int suite_sha256(void);
int suite_parse(void);
int suite_lsdb(void);

#endif /* VIGIA_TEST_H */
