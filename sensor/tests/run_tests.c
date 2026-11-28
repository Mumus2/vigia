/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

int g_checks = 0;
int g_fails = 0;

int main(void)
{
    suite_sha256();
    suite_fletcher();
    suite_parse();
    suite_lsdb();

    printf("\n%d checks, %d failures\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
