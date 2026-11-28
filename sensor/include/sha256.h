/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sha256.h — small, dependency-free SHA-256 (FIPS 180-4).
 *
 * Used by the portable core so unit tests and the LSDB build with nothing but
 * a C compiler. The attestation agent uses libsodium's SHA-256 instead; this
 * and that must produce identical digests over the same LSA body, which the
 * test suite checks against the FIPS test vectors.
 */
#ifndef VIGIA_SHA256_H
#define VIGIA_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[SHA256_DIGEST_LEN]);

/* One-shot convenience. */
void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

#endif /* VIGIA_SHA256_H */
