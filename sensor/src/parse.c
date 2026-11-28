/* SPDX-License-Identifier: Apache-2.0 */
#include "parse.h"

#include <string.h>

#include "ospf.h"

/* ---- bounds-checked big-endian readers --------------------------------- */

int vigia_read_u8(const uint8_t *buf, size_t len, size_t off, uint8_t *out)
{
    if (off + 1 > len)
        return VIGIA_ERR_TOO_SHORT;
    *out = buf[off];
    return VIGIA_OK;
}

int vigia_read_u16(const uint8_t *buf, size_t len, size_t off, uint16_t *out)
{
    /* off + 2 cannot overflow size_t in practice (off bounded by len which is
     * a real buffer), but order the check so the add is only reached when
     * off <= len. */
    if (off > len || len - off < 2)
        return VIGIA_ERR_TOO_SHORT;
    *out = (uint16_t)((uint16_t)buf[off] << 8 | (uint16_t)buf[off + 1]);
    return VIGIA_OK;
}

int vigia_read_u32(const uint8_t *buf, size_t len, size_t off, uint32_t *out)
{
    if (off > len || len - off < 4)
        return VIGIA_ERR_TOO_SHORT;
    *out = (uint32_t)buf[off] << 24 | (uint32_t)buf[off + 1] << 16 |
           (uint32_t)buf[off + 2] << 8 | (uint32_t)buf[off + 3];
    return VIGIA_OK;
}

/* ---- OSPF common header ------------------------------------------------- */

int ospf_parse_header(const uint8_t *buf, size_t len, ospf_header *out)
{
    if (buf == NULL || out == NULL)
        return VIGIA_ERR_TOO_SHORT;
    if (len < OSPF_HDR_LEN)
        return VIGIA_ERR_TOO_SHORT;

    uint8_t version = buf[OSPF_HDR_OFF_VERSION];
    if (version != OSPF_VERSION)
        return VIGIA_ERR_BAD_VERSION;

    uint8_t type = buf[OSPF_HDR_OFF_TYPE];
    if (type < OSPF_TYPE_HELLO || type > OSPF_TYPE_LSACK)
        return VIGIA_ERR_BAD_TYPE;

    uint16_t pktlen;
    (void)vigia_read_u16(buf, len, OSPF_HDR_OFF_PKTLEN, &pktlen);

    /* The declared packet length must cover at least the header and must not
     * claim more bytes than we actually captured. A packet_len > len means a
     * truncated capture or a lie; either way we refuse it. */
    if (pktlen < OSPF_HDR_LEN || pktlen > len)
        return VIGIA_ERR_LENGTH_MISMATCH;

    out->version = version;
    out->type = type;
    out->packet_len = pktlen;
    (void)vigia_read_u32(buf, len, OSPF_HDR_OFF_ROUTERID, &out->router_id);
    (void)vigia_read_u32(buf, len, OSPF_HDR_OFF_AREAID, &out->area_id);
    (void)vigia_read_u16(buf, len, OSPF_HDR_OFF_CHECKSUM, &out->checksum);
    (void)vigia_read_u16(buf, len, OSPF_HDR_OFF_AUTYPE, &out->autype);
    return VIGIA_OK;
}

/* One's-complement sum over a byte span, treating the 8-byte auth field as 0.
 * `buf` is the whole OSPF packet, summed over [0, packet_len). */
int ospf_header_checksum_ok(const uint8_t *buf, size_t len,
                            const ospf_header *hdr)
{
    if (hdr == NULL || hdr->packet_len < OSPF_HDR_LEN ||
        hdr->packet_len > len)
        return 0;

    const size_t n = hdr->packet_len;
    uint32_t sum = 0;

    for (size_t i = 0; i + 1 < n; i += 2) {
        /* Auth field occupies bytes [20, 28): skip it (treated as zero). */
        if (i >= OSPF_HDR_OFF_AUTH && i < OSPF_HDR_OFF_AUTH + 8)
            continue;
        sum += (uint32_t)buf[i] << 8 | (uint32_t)buf[i + 1];
    }
    /* Odd trailing byte, if any and not inside the auth hole. */
    if (n & 1) {
        size_t last = n - 1;
        if (!(last >= OSPF_HDR_OFF_AUTH && last < OSPF_HDR_OFF_AUTH + 8))
            sum += (uint32_t)buf[last] << 8;
    }

    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);

    uint16_t folded = (uint16_t)sum;
    /* For a correct packet the one's-complement sum of all 16-bit words
     * (checksum field included) folds to 0xffff. */
    return folded == 0xffff ? 1 : 0;
}

/* ---- LSA parsing -------------------------------------------------------- */

static int parse_lsa_at(const uint8_t *buf, size_t len, size_t off,
                        ospf_lsa *out)
{
    /* Need at least the 20-byte LSA header available. */
    if (off > len || len - off < OSPF_LSA_HDR_LEN)
        return VIGIA_ERR_TRUNCATED_LSA;

    uint16_t declared_len;
    (void)vigia_read_u16(buf, len, off + OSPF_LSA_OFF_LENGTH, &declared_len);

    if (declared_len < OSPF_LSA_HDR_LEN)
        return VIGIA_ERR_LSA_TOO_SHORT;
    if ((size_t)declared_len > len - off)
        return VIGIA_ERR_TRUNCATED_LSA;

    (void)vigia_read_u16(buf, len, off + OSPF_LSA_OFF_AGE, &out->age);
    (void)vigia_read_u8(buf, len, off + OSPF_LSA_OFF_OPTIONS, &out->options);
    (void)vigia_read_u8(buf, len, off + OSPF_LSA_OFF_TYPE, &out->type);
    (void)vigia_read_u32(buf, len, off + OSPF_LSA_OFF_LSID, &out->link_state_id);
    (void)vigia_read_u32(buf, len, off + OSPF_LSA_OFF_ADVRTR, &out->adv_router);
    uint32_t seq_u;
    (void)vigia_read_u32(buf, len, off + OSPF_LSA_OFF_SEQ, &seq_u);
    out->seq = (int32_t)seq_u;
    (void)vigia_read_u16(buf, len, off + OSPF_LSA_OFF_CHECKSUM, &out->checksum);
    out->length = declared_len;
    out->raw = buf + off;
    out->raw_len = declared_len;
    return VIGIA_OK;
}

int ospf_parse_lsa(const uint8_t *buf, size_t len, ospf_lsa *out)
{
    if (buf == NULL || out == NULL)
        return VIGIA_ERR_TOO_SHORT;
    return parse_lsa_at(buf, len, 0, out);
}

int ospf_lsu_next_lsa(const uint8_t *buf, size_t len, const ospf_header *hdr,
                      size_t *cursor, uint32_t *remaining, ospf_lsa *out)
{
    if (buf == NULL || hdr == NULL || cursor == NULL || remaining == NULL ||
        out == NULL)
        return VIGIA_ERR_TOO_SHORT;
    if (hdr->type != OSPF_TYPE_LSUPD)
        return VIGIA_ERR_BAD_TYPE;

    /* First call: validate the LSU body and read the LSA count. */
    if (*cursor == 0) {
        size_t body = OSPF_HDR_LEN;
        if ((size_t)hdr->packet_len < body + OSPF_LSU_HDR_LEN)
            return VIGIA_ERR_LENGTH_MISMATCH;
        uint32_t num;
        if (vigia_read_u32(buf, len, body + OSPF_LSU_OFF_NUM_LSAS, &num) !=
            VIGIA_OK)
            return VIGIA_ERR_TOO_SHORT;
        *remaining = num;
        *cursor = body + OSPF_LSU_HDR_LEN;
    }

    if (*remaining == 0)
        return 1; /* clean end: declared count exhausted */

    /* Bound all reads by the declared packet length, not the raw capture, so a
     * padded capture cannot smuggle extra LSAs past the count. */
    size_t limit = hdr->packet_len;
    if (*cursor >= limit)
        return 1; /* ran out of packet before count — tolerate as clean end */

    int rc = parse_lsa_at(buf, limit, *cursor, out);
    if (rc != VIGIA_OK)
        return rc;

    *cursor += out->length;
    (*remaining)--;
    return VIGIA_OK;
}
