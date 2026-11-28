/* SPDX-License-Identifier: Apache-2.0 */
#include "lsdb.h"

#include <stdlib.h>
#include <string.h>

#include "ospf.h"
#include "sha256.h"

/* Chained hash table of identities, plus a chained hash set of adv_routers. */

typedef struct node {
    lsdb_entry entry;
    struct node *next;
} node;

typedef struct rnode {
    uint32_t router;
    struct rnode *next;
} rnode;

struct lsdb {
    node **buckets;
    size_t nbuckets;
    size_t count;
    rnode **rbuckets;
    size_t nrbuckets;
    size_t rcount;
    uint32_t seq_jump_threshold;
};

static size_t key_hash(lsdb_key k)
{
    uint64_t h = 1469598103934665603ULL; /* FNV-1a over the key fields */
    uint8_t b[9];
    b[0] = k.type;
    memcpy(b + 1, &k.link_state_id, 4);
    memcpy(b + 5, &k.adv_router, 4);
    for (int i = 0; i < 9; i++) {
        h ^= b[i];
        h *= 1099511628211ULL;
    }
    return (size_t)h;
}

static int key_eq(lsdb_key a, lsdb_key b)
{
    return a.type == b.type && a.link_state_id == b.link_state_id &&
           a.adv_router == b.adv_router;
}

lsdb *lsdb_new(uint32_t seq_jump_threshold)
{
    lsdb *db = calloc(1, sizeof(*db));
    if (!db)
        return NULL;
    db->nbuckets = 256;
    db->nrbuckets = 64;
    db->buckets = calloc(db->nbuckets, sizeof(node *));
    db->rbuckets = calloc(db->nrbuckets, sizeof(rnode *));
    if (!db->buckets || !db->rbuckets) {
        free(db->buckets);
        free(db->rbuckets);
        free(db);
        return NULL;
    }
    db->seq_jump_threshold = seq_jump_threshold ? seq_jump_threshold : 1;
    return db;
}

void lsdb_free(lsdb *db)
{
    if (!db)
        return;
    for (size_t i = 0; i < db->nbuckets; i++) {
        node *n = db->buckets[i];
        while (n) {
            node *nx = n->next;
            free(n);
            n = nx;
        }
    }
    for (size_t i = 0; i < db->nrbuckets; i++) {
        rnode *r = db->rbuckets[i];
        while (r) {
            rnode *rx = r->next;
            free(r);
            r = rx;
        }
    }
    free(db->buckets);
    free(db->rbuckets);
    free(db);
}

static node *find_node(const lsdb *db, lsdb_key key)
{
    size_t idx = key_hash(key) % db->nbuckets;
    for (node *n = db->buckets[idx]; n; n = n->next)
        if (key_eq(n->entry.key, key))
            return n;
    return NULL;
}

/* Returns 1 if the router was newly inserted, 0 if already present, -1 OOM. */
static int router_seen(lsdb *db, uint32_t router)
{
    size_t idx = (size_t)(router * 2654435761u) % db->nrbuckets;
    for (rnode *r = db->rbuckets[idx]; r; r = r->next)
        if (r->router == router)
            return 0;
    rnode *nr = malloc(sizeof(*nr));
    if (!nr)
        return -1;
    nr->router = router;
    nr->next = db->rbuckets[idx];
    db->rbuckets[idx] = nr;
    db->rcount++;
    return 1;
}

int lsdb_ingest(lsdb *db, const ospf_lsa *lsa, uint64_t now_ns,
                uint32_t *events)
{
    uint32_t ev = 0;

    /* Body digest: SHA-256 over the LSA minus the 2-byte age, matching what
     * the attestation agent signs. raw_len >= 20 is guaranteed by the parser. */
    uint8_t digest[VIGIA_DIGEST_LEN];
    sha256(lsa->raw + OSPF_LSA_OFF_OPTIONS, lsa->raw_len - OSPF_LSA_OFF_OPTIONS,
           digest);

    if (lsa->age >= OSPF_MAX_AGE)
        ev |= LSDB_EV_MAXAGE;
    if (lsa->seq == OSPF_MAX_SEQ)
        ev |= LSDB_EV_MAXSEQ;

    int rseen = router_seen(db, lsa->adv_router);
    if (rseen < 0)
        return -1;
    if (rseen == 1)
        ev |= LSDB_EV_NEW_ROUTER;

    lsdb_key key = {lsa->type, lsa->link_state_id, lsa->adv_router};
    node *n = find_node(db, key);

    if (!n) {
        ev |= LSDB_EV_NEW_IDENTITY;
        size_t idx = key_hash(key) % db->nbuckets;
        n = calloc(1, sizeof(*n));
        if (!n)
            return -1;
        n->entry.key = key;
        n->entry.seq = lsa->seq;
        n->entry.checksum = lsa->checksum;
        n->entry.age = lsa->age;
        memcpy(n->entry.digest, digest, VIGIA_DIGEST_LEN);
        n->entry.first_seen_ns = now_ns;
        n->entry.last_seen_ns = now_ns;
        n->entry.times_seen = 1;
        n->next = db->buckets[idx];
        db->buckets[idx] = n;
        db->count++;
        if (events)
            *events = ev;
        return 0;
    }

    /* Existing identity: classify the transition. Use int64 to avoid signed
     * overflow when subtracting two int32 sequence numbers. */
    int64_t delta = (int64_t)lsa->seq - (int64_t)n->entry.seq;

    if (delta == 0) {
        if (lsa->checksum == n->entry.checksum &&
            memcmp(digest, n->entry.digest, VIGIA_DIGEST_LEN) != 0) {
            /* Same sequence AND same Fletcher checksum, different body: this is
             * exactly the disguised-LSA condition (Nakibly et al., 2012). */
            ev |= LSDB_EV_DISGUISED;
        }
    } else if (delta < 0) {
        ev |= LSDB_EV_SEQ_REGRESS;
    } else {
        if ((uint64_t)delta > (uint64_t)db->seq_jump_threshold)
            ev |= LSDB_EV_SEQ_JUMP;
    }

    /* Update stored instance to the more recent one (RFC 2328 13.1: higher seq
     * wins; equal seq -> higher checksum wins). Always refresh liveness. */
    int more_recent = (delta > 0) ||
                      (delta == 0 && lsa->checksum > n->entry.checksum);
    if (more_recent) {
        n->entry.seq = lsa->seq;
        n->entry.checksum = lsa->checksum;
        n->entry.age = lsa->age;
        memcpy(n->entry.digest, digest, VIGIA_DIGEST_LEN);
    }
    n->entry.last_seen_ns = now_ns;
    n->entry.times_seen++;

    if (events)
        *events = ev;
    return 0;
}

const lsdb_entry *lsdb_lookup(const lsdb *db, lsdb_key key)
{
    node *n = find_node(db, key);
    return n ? &n->entry : NULL;
}

size_t lsdb_size(const lsdb *db) { return db->count; }
size_t lsdb_router_count(const lsdb *db) { return db->rcount; }
