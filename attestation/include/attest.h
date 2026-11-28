/* SPDX-License-Identifier: Apache-2.0 */
/*
 * attest.h — VIGIA attestation: Ed25519 signatures over an LSA identity tuple.
 *
 * For every LSA a router originates, its agent signs
 *     (adv_router, lsa_type, link_state_id, seq, sha256(body))
 * so the collector can decide an LSA on the wire is legitimate only if a
 * matching, correctly-signed attestation exists ("origin validation for IGP").
 *
 * The signed message is a fixed, domain-separated, big-endian byte string so
 * that the C agent (libsodium) and the Python collector (PyNaCl) sign and
 * verify byte-for-byte identical input. See ATTEST_MSG_LEN below.
 */
#ifndef VIGIA_ATTEST_H
#define VIGIA_ATTEST_H

#include <stddef.h>
#include <stdint.h>

#include <sodium.h>

/* Domain separator; bump the version suffix if the layout ever changes. */
#define ATTEST_DOMAIN "VIGIA-ATT-v1"
#define ATTEST_DOMAIN_LEN 13 /* 12 chars + trailing NUL */

/* Canonical message layout (all integers big-endian):
 *   [0 ..12]  domain "VIGIA-ATT-v1\0"   (13 bytes)
 *   [13]      lsa_type                  (u8)
 *   [14..17]  link_state_id             (u32 BE)
 *   [18..21]  adv_router                (u32 BE)
 *   [22..25]  seq                       (i32 BE, two's complement)
 *   [26..57]  sha256(body)              (32 bytes)
 */
#define ATTEST_MSG_LEN (ATTEST_DOMAIN_LEN + 1 + 4 + 4 + 4 + 32) /* = 58 */

#define ATTEST_PK_LEN crypto_sign_PUBLICKEYBYTES  /* 32 */
#define ATTEST_SK_LEN crypto_sign_SECRETKEYBYTES  /* 64 */
#define ATTEST_SIG_LEN crypto_sign_BYTES          /* 64 */
#define ATTEST_DIGEST_LEN crypto_hash_sha256_BYTES /* 32 */

typedef struct {
    uint32_t adv_router;
    uint32_t link_state_id;
    int32_t seq;
    uint8_t lsa_type;
    uint8_t digest[ATTEST_DIGEST_LEN];
} attest_tuple;

/* Must be called once before any other function (initialises libsodium).
 * Returns 0 on success, -1 on failure. */
int attest_init(void);

/* Serialise `t` into the canonical ATTEST_MSG_LEN-byte message in `out`.
 * `out` must have room for ATTEST_MSG_LEN bytes. Cannot fail. */
void attest_build_message(const attest_tuple *t, uint8_t out[ATTEST_MSG_LEN]);

/* Compute the body digest over an LSA: sha256 of lsa[2 .. lsa_len) (the LS age
 * field is excluded, matching the sensor). Returns 0 on success, -1 if
 * lsa_len < 20. */
int attest_body_digest(const uint8_t *lsa, size_t lsa_len,
                       uint8_t out[ATTEST_DIGEST_LEN]);

/* Sign the canonical message for `t` with secret key `sk`. Writes the 64-byte
 * detached signature to `sig`. Returns 0 on success, -1 on failure. */
int attest_sign(const attest_tuple *t, const uint8_t sk[ATTEST_SK_LEN],
               uint8_t sig[ATTEST_SIG_LEN]);

/* Verify `sig` over the canonical message for `t` using public key `pk`.
 * Returns 1 if valid, 0 if invalid. */
int attest_verify(const attest_tuple *t, const uint8_t pk[ATTEST_PK_LEN],
                 const uint8_t sig[ATTEST_SIG_LEN]);

/* Generate a fresh Ed25519 keypair. Returns 0 on success. */
int attest_keypair(uint8_t pk[ATTEST_PK_LEN], uint8_t sk[ATTEST_SK_LEN]);

#endif /* VIGIA_ATTEST_H */
