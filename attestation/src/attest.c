/* SPDX-License-Identifier: Apache-2.0 */
#include "attest.h"

#include <string.h>

static void put_u32_be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int attest_init(void)
{
    return sodium_init() < 0 ? -1 : 0;
}

void attest_build_message(const attest_tuple *t, uint8_t out[ATTEST_MSG_LEN])
{
    size_t o = 0;
    memcpy(out + o, ATTEST_DOMAIN, ATTEST_DOMAIN_LEN); /* incl. trailing NUL */
    o += ATTEST_DOMAIN_LEN;
    out[o++] = t->lsa_type;
    put_u32_be(out + o, t->link_state_id);
    o += 4;
    put_u32_be(out + o, t->adv_router);
    o += 4;
    put_u32_be(out + o, (uint32_t)t->seq); /* two's complement, big-endian */
    o += 4;
    memcpy(out + o, t->digest, ATTEST_DIGEST_LEN);
    o += ATTEST_DIGEST_LEN;
    /* o == ATTEST_MSG_LEN by construction. */
}

int attest_body_digest(const uint8_t *lsa, size_t lsa_len,
                       uint8_t out[ATTEST_DIGEST_LEN])
{
    if (lsa_len < 20) /* OSPF_LSA_HDR_LEN */
        return -1;
    /* Skip the 2-byte LS age field, exactly as the sensor does. */
    crypto_hash_sha256(out, lsa + 2, lsa_len - 2);
    return 0;
}

int attest_sign(const attest_tuple *t, const uint8_t sk[ATTEST_SK_LEN],
               uint8_t sig[ATTEST_SIG_LEN])
{
    uint8_t msg[ATTEST_MSG_LEN];
    attest_build_message(t, msg);
    return crypto_sign_detached(sig, NULL, msg, sizeof msg, sk) == 0 ? 0 : -1;
}

int attest_verify(const attest_tuple *t, const uint8_t pk[ATTEST_PK_LEN],
                 const uint8_t sig[ATTEST_SIG_LEN])
{
    uint8_t msg[ATTEST_MSG_LEN];
    attest_build_message(t, msg);
    return crypto_sign_verify_detached(sig, msg, sizeof msg, pk) == 0 ? 1 : 0;
}

int attest_keypair(uint8_t pk[ATTEST_PK_LEN], uint8_t sk[ATTEST_SK_LEN])
{
    return crypto_sign_keypair(pk, sk) == 0 ? 0 : -1;
}
