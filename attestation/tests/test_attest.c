/* SPDX-License-Identifier: Apache-2.0 */
/* Attestation unit tests. Also cross-checks that libsodium's SHA-256 (used by
 * the agent) and the sensor's dependency-free SHA-256 agree on the LSA body
 * digest — the two must match or attestation and detection would disagree. */
#include <stdio.h>
#include <string.h>

#include "attest.h"
#include "sha256.h" /* sensor's implementation */

static int checks, fails;
#define CHECK(c)                                                               \
    do {                                                                       \
        checks++;                                                              \
        if (!(c)) { fails++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } \
    } while (0)

int main(void)
{
    if (attest_init() != 0) {
        printf("libsodium init failed\n");
        return 1;
    }

    uint8_t pk[ATTEST_PK_LEN], sk[ATTEST_SK_LEN];
    CHECK(attest_keypair(pk, sk) == 0);

    attest_tuple t = {
        .adv_router = 0x0a000001u,
        .link_state_id = 0x0a000001u,
        .seq = (int32_t)0x80000002,
        .lsa_type = 1,
    };
    for (int i = 0; i < ATTEST_DIGEST_LEN; i++)
        t.digest[i] = (uint8_t)(i * 7 + 1);

    uint8_t sig[ATTEST_SIG_LEN];
    CHECK(attest_sign(&t, sk, sig) == 0);
    CHECK(attest_verify(&t, pk, sig) == 1);

    /* Canonical message is exactly 58 bytes and domain-separated. */
    uint8_t msg[ATTEST_MSG_LEN];
    attest_build_message(&t, msg);
    CHECK(ATTEST_MSG_LEN == 58);
    CHECK(memcmp(msg, ATTEST_DOMAIN, ATTEST_DOMAIN_LEN) == 0);

    /* Tampering with any signed field must break verification. */
    attest_tuple t2 = t;
    t2.seq ^= 1;
    CHECK(attest_verify(&t2, pk, sig) == 0);
    t2 = t;
    t2.digest[0] ^= 0xFF;
    CHECK(attest_verify(&t2, pk, sig) == 0);
    t2 = t;
    t2.adv_router ^= 0x01000000u;
    CHECK(attest_verify(&t2, pk, sig) == 0);

    /* A flipped signature bit must not verify. */
    uint8_t badsig[ATTEST_SIG_LEN];
    memcpy(badsig, sig, sizeof badsig);
    badsig[10] ^= 0x80;
    CHECK(attest_verify(&t, pk, badsig) == 0);

    /* A different key must not verify. */
    uint8_t pk2[ATTEST_PK_LEN], sk2[ATTEST_SK_LEN];
    CHECK(attest_keypair(pk2, sk2) == 0);
    CHECK(attest_verify(&t, pk2, sig) == 0);

    /* Cross-check: libsodium SHA-256 (agent) == sensor SHA-256 over lsa[2:]. */
    uint8_t lsa[40];
    for (int i = 0; i < 40; i++)
        lsa[i] = (uint8_t)(i * 3 + 5);
    uint8_t d_agent[ATTEST_DIGEST_LEN], d_sensor[SHA256_DIGEST_LEN];
    CHECK(attest_body_digest(lsa, sizeof lsa, d_agent) == 0);
    sha256(lsa + 2, sizeof lsa - 2, d_sensor);
    CHECK(memcmp(d_agent, d_sensor, 32) == 0);

    /* body digest rejects undersized input */
    CHECK(attest_body_digest(lsa, 10, d_agent) == -1);

    printf("\n%d checks, %d failures\n", checks, fails);
    return fails == 0 ? 0 : 1;
}
