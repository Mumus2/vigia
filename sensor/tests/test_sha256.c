/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

#include <string.h>

#include "sha256.h"

static int hexeq(const uint8_t *d, const char *hex)
{
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LEN; i++) {
        char hi = H[d[i] >> 4], lo = H[d[i] & 0xf];
        if (hi != hex[i * 2] || lo != hex[i * 2 + 1])
            return 0;
    }
    return 1;
}

int suite_sha256(void)
{
    printf("[sha256]\n");
    uint8_t d[SHA256_DIGEST_LEN];

    /* FIPS 180-4 vectors. */
    sha256((const uint8_t *)"", 0, d);
    CHECK(hexeq(d, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b"
                   "7852b855"));

    sha256((const uint8_t *)"abc", 3, d);
    CHECK(hexeq(d, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61"
                   "f20015ad"));

    const char *msg =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256((const uint8_t *)msg, strlen(msg), d);
    CHECK(hexeq(d, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd4"
                   "19db06c1"));

    /* Streaming in odd chunks must match one-shot. */
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, (const uint8_t *)"ab", 2);
    sha256_update(&c, (const uint8_t *)"c", 1);
    uint8_t d2[SHA256_DIGEST_LEN];
    sha256_final(&c, d2);
    sha256((const uint8_t *)"abc", 3, d);
    CHECK(memcmp(d, d2, SHA256_DIGEST_LEN) == 0);

    return g_fails;
}
