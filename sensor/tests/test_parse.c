/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

#include <string.h>

#include "helpers.h"
#include "ospf.h"
#include "parse.h"

int suite_parse(void)
{
    printf("[parse]\n");
    ospf_header hdr;

    /* Too short. */
    uint8_t tiny[10] = {0};
    CHECK_EQ_INT(ospf_parse_header(tiny, sizeof tiny, &hdr),
                 VIGIA_ERR_TOO_SHORT);

    /* Bad version. */
    uint8_t h[64];
    build_header(h, OSPF_TYPE_HELLO, OSPF_HDR_LEN, 0x0a000001u, 0);
    h[OSPF_HDR_OFF_VERSION] = 1;
    CHECK_EQ_INT(ospf_parse_header(h, OSPF_HDR_LEN, &hdr),
                 VIGIA_ERR_BAD_VERSION);

    /* Bad type. */
    build_header(h, 9, OSPF_HDR_LEN, 0x0a000001u, 0);
    CHECK_EQ_INT(ospf_parse_header(h, OSPF_HDR_LEN, &hdr), VIGIA_ERR_BAD_TYPE);

    /* Declared packet_len larger than buffer -> rejected. */
    build_header(h, OSPF_TYPE_HELLO, 200, 0x0a000001u, 0);
    CHECK_EQ_INT(ospf_parse_header(h, OSPF_HDR_LEN, &hdr),
                 VIGIA_ERR_LENGTH_MISMATCH);

    /* Declared packet_len smaller than header -> rejected. */
    build_header(h, OSPF_TYPE_HELLO, 10, 0x0a000001u, 0);
    CHECK_EQ_INT(ospf_parse_header(h, OSPF_HDR_LEN, &hdr),
                 VIGIA_ERR_LENGTH_MISMATCH);

    /* Valid header + valid checksum. */
    build_header(h, OSPF_TYPE_HELLO, OSPF_HDR_LEN, 0x0a000001u, 0);
    finalize_ospf_checksum(h, OSPF_HDR_LEN);
    CHECK_EQ_INT(ospf_parse_header(h, OSPF_HDR_LEN, &hdr), VIGIA_OK);
    CHECK_EQ_INT(hdr.router_id, 0x0a000001u);
    CHECK_EQ_INT(ospf_header_checksum_ok(h, OSPF_HDR_LEN, &hdr), 1);

    /* Corrupting a data byte (part of the Router ID) breaks the checksum. */
    h[OSPF_HDR_OFF_ROUTERID] ^= 0xFF;
    CHECK_EQ_INT(ospf_header_checksum_ok(h, OSPF_HDR_LEN, &hdr), 0);

    /* ---- LSU iteration over two LSAs ---- */
    uint8_t pkt[256];
    build_header(pkt, OSPF_TYPE_LSUPD, 0 /*fixed below*/, 0x0a000001u, 0);
    size_t off = OSPF_HDR_LEN;
    put_u32(pkt + off, 2); /* LSA count */
    off += OSPF_LSU_HDR_LEN;
    size_t l1 = build_lsa(pkt + off, OSPF_LSA_ROUTER, 0x0a000001u, 0x0a000001u,
                          0x80000002, 20, 0x11, 16);
    off += l1;
    size_t l2 = build_lsa(pkt + off, OSPF_LSA_NETWORK, 0x0a000002u, 0x0a000001u,
                          0x80000003, 21, 0x22, 12);
    off += l2;
    put_u16(pkt + OSPF_HDR_OFF_PKTLEN, (uint16_t)off);

    CHECK_EQ_INT(ospf_parse_header(pkt, off, &hdr), VIGIA_OK);

    size_t cursor = 0;
    uint32_t remaining = 0;
    ospf_lsa lsa;
    int rc = ospf_lsu_next_lsa(pkt, off, &hdr, &cursor, &remaining, &lsa);
    CHECK_EQ_INT(rc, VIGIA_OK);
    CHECK_EQ_INT(lsa.type, OSPF_LSA_ROUTER);
    CHECK_EQ_INT(lsa.seq, (int32_t)0x80000002);
    CHECK_EQ_INT(fletcher_lsa_verify(lsa.raw, lsa.raw_len), 1);

    rc = ospf_lsu_next_lsa(pkt, off, &hdr, &cursor, &remaining, &lsa);
    CHECK_EQ_INT(rc, VIGIA_OK);
    CHECK_EQ_INT(lsa.type, OSPF_LSA_NETWORK);

    rc = ospf_lsu_next_lsa(pkt, off, &hdr, &cursor, &remaining, &lsa);
    CHECK_EQ_INT(rc, 1); /* clean end */

    /* ---- Malformed: LSA declaring length < 20 ---- */
    uint8_t bad[64];
    build_header(bad, OSPF_TYPE_LSUPD, 0, 0x0a000001u, 0);
    put_u32(bad + OSPF_HDR_LEN, 1);
    size_t boff = OSPF_HDR_LEN + OSPF_LSU_HDR_LEN;
    size_t bl = build_lsa(bad + boff, OSPF_LSA_ROUTER, 1, 1, 1, 1, 0, 8);
    put_u16(bad + boff + OSPF_LSA_OFF_LENGTH, 5); /* lie: too short */
    put_u16(bad + OSPF_HDR_OFF_PKTLEN, (uint16_t)(boff + bl));
    CHECK_EQ_INT(ospf_parse_header(bad, boff + bl, &hdr), VIGIA_OK);
    cursor = 0;
    remaining = 0;
    rc = ospf_lsu_next_lsa(bad, boff + bl, &hdr, &cursor, &remaining, &lsa);
    CHECK_EQ_INT(rc, VIGIA_ERR_LSA_TOO_SHORT);

    /* ---- Malformed: LSA declaring length beyond the packet ---- */
    build_header(bad, OSPF_TYPE_LSUPD, 0, 0x0a000001u, 0);
    put_u32(bad + OSPF_HDR_LEN, 1);
    bl = build_lsa(bad + boff, OSPF_LSA_ROUTER, 1, 1, 1, 1, 0, 8);
    put_u16(bad + boff + OSPF_LSA_OFF_LENGTH, 400); /* lie: overruns */
    put_u16(bad + OSPF_HDR_OFF_PKTLEN, (uint16_t)(boff + bl));
    CHECK_EQ_INT(ospf_parse_header(bad, boff + bl, &hdr), VIGIA_OK);
    cursor = 0;
    remaining = 0;
    rc = ospf_lsu_next_lsa(bad, boff + bl, &hdr, &cursor, &remaining, &lsa);
    CHECK_EQ_INT(rc, VIGIA_ERR_TRUNCATED_LSA);

    return g_fails;
}
