/* SPDX-License-Identifier: Apache-2.0 */
/*
 * lsdb.h — the sensor's own copy of the Link State Database.
 *
 * An LSA instance is identified by (type, link_state_id, adv_router) — the LSA
 * "identity" of RFC 2328 12.1. For each identity we keep the most recent
 * instance we have seen, plus enough history to recognise the anomalies the
 * detection engine cares about:
 *
 *   - a brand-new adv_router (router-id) appearing;
 *   - a sequence-number jump that is larger than expected;
 *   - a MaxAge or MaxSeq instance;
 *   - TWO instances that share (seq, checksum) but differ in body hash — the
 *     disguised-LSA signature.
 *
 * This module is pure and portable: no sockets, no syscalls. It is fed parsed
 * LSAs by the capture layer and queried by the detection engine. Memory is
 * owned by the lsdb (it copies the LSA body it stores).
 */
#ifndef VIGIA_LSDB_H
#define VIGIA_LSDB_H

#include <stddef.h>
#include <stdint.h>

#include "parse.h"

/* 32-byte body digest (SHA-256) of the LSA minus its age field. The digest is
 * what the attestation agent signs and what the detection engine compares. */
#define VIGIA_DIGEST_LEN 32

typedef struct {
    uint8_t type;
    uint32_t link_state_id;
    uint32_t adv_router;
} lsdb_key;

typedef struct {
    lsdb_key key;
    int32_t seq;
    uint16_t checksum;
    uint16_t age;
    uint8_t digest[VIGIA_DIGEST_LEN];
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    uint32_t times_seen;
} lsdb_entry;

/* Events raised when an LSA is ingested. Several may fire for one LSA. */
typedef enum {
    LSDB_EV_NEW_IDENTITY = 1 << 0,  /* first time we see this (type,lsid,rtr) */
    LSDB_EV_NEW_ROUTER = 1 << 1,    /* first time we see this adv_router at all */
    LSDB_EV_SEQ_JUMP = 1 << 2,      /* seq advanced by more than the threshold */
    LSDB_EV_SEQ_REGRESS = 1 << 3,   /* seq went backwards (possible rollback) */
    LSDB_EV_MAXAGE = 1 << 4,        /* age == OSPF_MAX_AGE (flush/forged flush) */
    LSDB_EV_MAXSEQ = 1 << 5,        /* seq == OSPF_MAX_SEQ */
    LSDB_EV_DISGUISED = 1 << 6      /* same (seq,checksum), different digest */
} lsdb_event_flags;

typedef struct lsdb lsdb;

/* Create/destroy. `seq_jump_threshold` is the max seq delta considered normal
 * for a refresh (RFC 2328 refreshes increment by 1); a larger jump raises
 * LSDB_EV_SEQ_JUMP. Returns NULL on allocation failure. */
lsdb *lsdb_new(uint32_t seq_jump_threshold);
void lsdb_free(lsdb *db);

/*
 * Ingest one parsed LSA observed at time `now_ns`. The LSA's body digest is
 * computed internally from lsa->raw over bytes [2, raw_len) (age excluded),
 * matching what the attestation agent signs.
 *
 * Writes the OR of all lsdb_event_flags that apply into `*events` (0 if none,
 * e.g. an unchanged refresh). Returns 0 on success, -1 on allocation failure.
 * The ingested LSA is copied; the caller may free its buffer afterwards.
 */
int lsdb_ingest(lsdb *db, const ospf_lsa *lsa, uint64_t now_ns,
                uint32_t *events);

/* Look up the current stored instance for an identity. Returns a borrowed
 * pointer valid until the next mutating call, or NULL if absent. */
const lsdb_entry *lsdb_lookup(const lsdb *db, lsdb_key key);

/* Number of distinct LSA identities currently stored. */
size_t lsdb_size(const lsdb *db);

/* Number of distinct adv_routers (router-ids) seen. */
size_t lsdb_router_count(const lsdb *db);

#endif /* VIGIA_LSDB_H */
