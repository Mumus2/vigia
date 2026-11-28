/* SPDX-License-Identifier: Apache-2.0 */
/* Shared builders for constructing well-formed OSPF test packets/LSAs. */
#ifndef VIGIA_TEST_HELPERS_H
#define VIGIA_TEST_HELPERS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fletcher.h"
#include "ospf.h"

static inline void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static inline void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Build an LSA into `buf` (capacity >= body_len + 20). Body is filled with
 * `fill`. A valid Fletcher LS checksum is computed and stored. Returns the
 * total LSA length. */
static inline size_t build_lsa(uint8_t *buf, uint8_t type, uint32_t lsid,
                               uint32_t advrtr, int32_t seq, uint16_t age,
                               uint8_t fill, size_t body_len)
{
    size_t total = OSPF_LSA_HDR_LEN + body_len;
    memset(buf, 0, total);
    put_u16(buf + OSPF_LSA_OFF_AGE, age);
    buf[OSPF_LSA_OFF_OPTIONS] = 0x22;
    buf[OSPF_LSA_OFF_TYPE] = type;
    put_u32(buf + OSPF_LSA_OFF_LSID, lsid);
    put_u32(buf + OSPF_LSA_OFF_ADVRTR, advrtr);
    put_u32(buf + OSPF_LSA_OFF_SEQ, (uint32_t)seq);
    put_u16(buf + OSPF_LSA_OFF_LENGTH, (uint16_t)total);
    memset(buf + OSPF_LSA_HDR_LEN, fill, body_len);
    /* checksum field already zero; compute and store big-endian */
    put_u16(buf + OSPF_LSA_OFF_CHECKSUM, 0);
    uint16_t ck = fletcher_lsa_compute(buf, total);
    put_u16(buf + OSPF_LSA_OFF_CHECKSUM, ck);
    return total;
}

/* Compute and insert the OSPF header checksum (IP one's-complement over the
 * packet with the auth field treated as zero). `buf` holds the full packet of
 * length `pktlen`; the checksum field at offset 16 is overwritten. */
static inline void finalize_ospf_checksum(uint8_t *buf, size_t pktlen)
{
    put_u16(buf + OSPF_HDR_OFF_CHECKSUM, 0);
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < pktlen; i += 2) {
        if (i >= OSPF_HDR_OFF_AUTH && i < OSPF_HDR_OFF_AUTH + 8)
            continue;
        sum += (uint32_t)buf[i] << 8 | (uint32_t)buf[i + 1];
    }
    if (pktlen & 1) {
        size_t last = pktlen - 1;
        if (!(last >= OSPF_HDR_OFF_AUTH && last < OSPF_HDR_OFF_AUTH + 8))
            sum += (uint32_t)buf[last] << 8;
    }
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    put_u16(buf + OSPF_HDR_OFF_CHECKSUM, (uint16_t)(~sum & 0xffff));
}

/* Build an OSPF common header into buf (>= 24 bytes). Does not set checksum. */
static inline void build_header(uint8_t *buf, uint8_t type, uint16_t pktlen,
                                uint32_t router_id, uint32_t area_id)
{
    memset(buf, 0, OSPF_HDR_LEN);
    buf[OSPF_HDR_OFF_VERSION] = OSPF_VERSION;
    buf[OSPF_HDR_OFF_TYPE] = type;
    put_u16(buf + OSPF_HDR_OFF_PKTLEN, pktlen);
    put_u32(buf + OSPF_HDR_OFF_ROUTERID, router_id);
    put_u32(buf + OSPF_HDR_OFF_AREAID, area_id);
}

#endif /* VIGIA_TEST_HELPERS_H */
