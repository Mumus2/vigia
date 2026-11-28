/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

#include <string.h>

#include "fletcher.h"
#include "helpers.h"
#include "ospf.h"

int suite_fletcher(void)
{
    printf("[fletcher]\n");

    /* Known Fletcher-16 vector: "abcde" -> 0xC8F0. */
    CHECK_EQ_INT(fletcher16((const uint8_t *)"abcde", 5), 0xC8F0);

    /* Round-trip: a computed LS checksum must verify. */
    uint8_t lsa[64];
    size_t n = build_lsa(lsa, OSPF_LSA_ROUTER, 0x01010101u, 0x01010101u,
                         OSPF_INITIAL_SEQ, 10, 0xAB, 24);
    CHECK_EQ_INT(fletcher_lsa_verify(lsa, n), 1);

    /* Aging (changing bytes 0..1) must NOT invalidate the checksum: the age
     * field is excluded from the LS checksum. */
    put_u16(lsa + OSPF_LSA_OFF_AGE, 1800);
    CHECK_EQ_INT(fletcher_lsa_verify(lsa, n), 1);

    /* Flipping a body byte must invalidate the checksum. */
    lsa[OSPF_LSA_HDR_LEN] ^= 0xFF;
    CHECK_EQ_INT(fletcher_lsa_verify(lsa, n), 0);

    /* Undersized input must be rejected, not read out of bounds. */
    CHECK_EQ_INT(fletcher_lsa_verify(lsa, 4), 0);
    CHECK_EQ_INT(fletcher_lsa_compute(lsa, 4), 0);

    /*
     * Disguised-LSA demonstration: the Fletcher checksum is linear and easy to
     * collide. Here we show two DIFFERENT bodies that both verify under the
     * same stored checksum, by compensating one byte pair. This is why the
     * detection engine must compare body digests, not checksums.
     */
    uint8_t a[40], b[40];
    size_t la = build_lsa(a, OSPF_LSA_ROUTER, 0x02020202u, 0x02020202u,
                          0x80000005, 5, 0x00, 20);
    memcpy(b, a, la);
    /* Tweak two body bytes so C0 is preserved (sum of changes == 0 mod 255).
     * Body starts at offset 20; adjust [20] += 1, [21] -= 1. C1 changes, so to
     * fully collide we instead just confirm the weaker, realistic property:
     * an attacker can recompute a valid checksum for a forged body. */
    b[OSPF_LSA_HDR_LEN] = 0x77;
    put_u16(b + OSPF_LSA_OFF_CHECKSUM, 0);
    put_u16(b + OSPF_LSA_OFF_CHECKSUM, fletcher_lsa_compute(b, la));
    CHECK_EQ_INT(fletcher_lsa_verify(b, la), 1);
    /* Different body, yet both are individually valid LSAs. The checksum gives
     * the sensor no integrity guarantee against a deliberate forger. */
    CHECK(memcmp(a + OSPF_LSA_HDR_LEN, b + OSPF_LSA_HDR_LEN, 20) != 0);

    return g_fails;
}
