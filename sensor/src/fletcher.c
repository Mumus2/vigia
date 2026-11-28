/* SPDX-License-Identifier: Apache-2.0 */
#include "fletcher.h"

#include "ospf.h"

/*
 * Fletcher checksum, mod 255, per ISO 8473 / RFC 1008.
 *
 * We reduce C0 and C1 modulo 255 on every byte. Modular addition is a ring
 * homomorphism, so stepwise reduction yields the same residues as reducing
 * once at the end, while making integer overflow impossible even for a
 * maximum-size (65535-byte) LSA.
 */
uint16_t fletcher16(const uint8_t *data, size_t len)
{
    unsigned c0 = 0, c1 = 0;
    for (size_t i = 0; i < len; i++) {
        c0 = (c0 + data[i]) % 255;
        c1 = (c1 + c0) % 255;
    }
    return (uint16_t)((c1 << 8) | c0);
}

int fletcher_lsa_verify(const uint8_t *lsa, size_t len)
{
    if (len < OSPF_LSA_HDR_LEN)
        return 0;

    /* Checksum covers bytes [2, len): the LS age field (bytes 0..1) is
     * excluded. A valid LSA leaves the ISO-8473 residual (C0, C1) == (0, 0). */
    unsigned c0 = 0, c1 = 0;
    for (size_t i = OSPF_LSA_OFF_OPTIONS; i < len; i++) {
        c0 = (c0 + lsa[i]) % 255;
        c1 = (c1 + c0) % 255;
    }
    return (c0 == 0 && c1 == 0) ? 1 : 0;
}

uint16_t fletcher_lsa_compute(const uint8_t *lsa, size_t len)
{
    if (len < OSPF_LSA_HDR_LEN)
        return 0;

    /* Checksummed span: data = &lsa[2], span_len = len - 2.
     * Within that span the checksum field sits at:
     *   OSPF_LSA_OFF_CHECKSUM - OSPF_LSA_OFF_OPTIONS = 16 - 2 = 14. */
    const size_t span_len = len - OSPF_LSA_OFF_OPTIONS;
    const size_t cksum_off = OSPF_LSA_OFF_CHECKSUM - OSPF_LSA_OFF_OPTIONS;

    unsigned c0 = 0, c1 = 0;
    for (size_t i = OSPF_LSA_OFF_OPTIONS; i < len; i++) {
        /* The caller guarantees the two checksum octets are zero on entry. */
        c0 = (c0 + lsa[i]) % 255;
        c1 = (c1 + c0) % 255;
    }

    /* RFC 1008 closed form for the two check octets (Quagga/FRR form). */
    int x = (int)(((span_len - cksum_off - 1) * c0 + (255 - c1 % 255)) % 255);
    /* The expression above equals ((span_len - cksum_off - 1)*c0 - c1) mod 255
     * computed without going negative. Normalise the 0 case to 255. */
    if (x == 0)
        x = 255;

    int y = 510 - (int)c0 - x;
    if (y > 255)
        y -= 255;

    return (uint16_t)(((unsigned)x << 8) | (unsigned)(y & 0xff));
}
