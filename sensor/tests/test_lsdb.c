/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

#include <string.h>

#include "helpers.h"
#include "lsdb.h"
#include "ospf.h"
#include "parse.h"

static int ingest_raw(lsdb *db, const uint8_t *raw, size_t len, uint64_t t,
                      uint32_t *ev)
{
    ospf_lsa lsa;
    if (ospf_parse_lsa(raw, len, &lsa) != VIGIA_OK)
        return -2;
    return lsdb_ingest(db, &lsa, t, ev);
}

int suite_lsdb(void)
{
    printf("[lsdb]\n");
    lsdb *db = lsdb_new(1); /* seq jump threshold = 1 (normal refresh) */
    CHECK(db != NULL);

    uint8_t a[64];
    uint32_t ev = 0;

    /* First observation: new identity AND new router. */
    size_t la = build_lsa(a, OSPF_LSA_ROUTER, 0x0a000001u, 0x0a000001u,
                          0x80000002, 100, 0xAA, 24);
    CHECK_EQ_INT(ingest_raw(db, a, la, 1000, &ev), 0);
    CHECK(ev & LSDB_EV_NEW_IDENTITY);
    CHECK(ev & LSDB_EV_NEW_ROUTER);
    CHECK_EQ_INT(lsdb_size(db), 1);
    CHECK_EQ_INT(lsdb_router_count(db), 1);

    /* Identical refresh (same seq/checksum/body): no anomaly. */
    CHECK_EQ_INT(ingest_raw(db, a, la, 1100, &ev), 0);
    CHECK_EQ_INT(ev, 0);

    /* Normal refresh (+1 seq): no anomaly, no new router. */
    uint8_t b[64];
    size_t lb = build_lsa(b, OSPF_LSA_ROUTER, 0x0a000001u, 0x0a000001u,
                          0x80000003, 50, 0xAA, 24);
    CHECK_EQ_INT(ingest_raw(db, b, lb, 1200, &ev), 0);
    CHECK_EQ_INT(ev, 0);

    /* Sequence jump beyond threshold. */
    size_t lc = build_lsa(b, OSPF_LSA_ROUTER, 0x0a000001u, 0x0a000001u,
                          0x80000050, 50, 0xAA, 24);
    CHECK_EQ_INT(ingest_raw(db, b, lc, 1300, &ev), 0);
    CHECK(ev & LSDB_EV_SEQ_JUMP);

    /* Sequence regression (older instance). */
    size_t ld = build_lsa(b, OSPF_LSA_ROUTER, 0x0a000001u, 0x0a000001u,
                          0x80000004, 50, 0xAA, 24);
    CHECK_EQ_INT(ingest_raw(db, b, ld, 1400, &ev), 0);
    CHECK(ev & LSDB_EV_SEQ_REGRESS);

    /* MaxAge flush. */
    size_t le = build_lsa(b, OSPF_LSA_NETWORK, 0x0a000002u, 0x0a000001u,
                          0x80000002, OSPF_MAX_AGE, 0xBB, 12);
    CHECK_EQ_INT(ingest_raw(db, b, le, 1500, &ev), 0);
    CHECK(ev & LSDB_EV_MAXAGE);
    CHECK(ev & LSDB_EV_NEW_IDENTITY);
    CHECK(!(ev & LSDB_EV_NEW_ROUTER)); /* same adv_router as before */

    /* MaxSeq. */
    size_t lf = build_lsa(b, OSPF_LSA_SUMMARY_NET, 0x0a000003u, 0x0a000001u,
                          OSPF_MAX_SEQ, 10, 0xCC, 12);
    CHECK_EQ_INT(ingest_raw(db, b, lf, 1600, &ev), 0);
    CHECK(ev & LSDB_EV_MAXSEQ);

    /* ---- Disguised LSA: same identity, same seq, same checksum, different
     * body. We force a checksum collision by constructing the second LSA so
     * its stored checksum equals the first's while the body differs. ---- */
    lsdb *db2 = lsdb_new(1);
    uint8_t x[40], y[40];
    size_t lx = build_lsa(x, OSPF_LSA_ROUTER, 0x0b000001u, 0x0b000001u,
                          0x80000009, 30, 0x10, 16);
    CHECK_EQ_INT(ingest_raw(db2, x, lx, 2000, &ev), 0);

    /* The attacker crafts a forged body but writes the SAME checksum field and
     * SAME sequence number as the real LSA. (A real Fletcher collision is
     * forgeable — see the fletcher suite — but what the sensor keys on is the
     * parsed (seq, checksum) pair versus the body digest, so the forged
     * checksum field is what matters here.) The detector must flag it. */
    size_t body0 = OSPF_LSA_HDR_LEN;
    memcpy(y, x, lx);
    y[body0] = (uint8_t)(x[body0] ^ 0xFF); /* different body */
    /* Keep y's checksum field identical to x's (the disguise). */
    y[OSPF_LSA_OFF_CHECKSUM] = x[OSPF_LSA_OFF_CHECKSUM];
    y[OSPF_LSA_OFF_CHECKSUM + 1] = x[OSPF_LSA_OFF_CHECKSUM + 1];
    CHECK(memcmp(x + body0, y + body0, lx - body0) != 0);
    CHECK_EQ_INT(ingest_raw(db2, y, lx, 2100, &ev), 0);
    CHECK(ev & LSDB_EV_DISGUISED);
    lsdb_free(db2);

    lsdb_free(db);
    return g_fails;
}
