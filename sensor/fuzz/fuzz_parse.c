/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libFuzzer harness for the OSPF parser — the sensor's untrusted-input
 * boundary. The fuzzer feeds arbitrary bytes as if they were the payload of an
 * IP proto-89 packet. The parser and LSDB must never read out of bounds,
 * overflow, or crash, regardless of input. Build:
 *
 *   make fuzz && ./build/fuzz_parse -max_len=2048 fuzz-corpus/
 *
 * CI runs this for a fixed number of iterations with ASan+UBSan; any finding
 * is a release blocker (see docs/SPEC.md, "Definition of done").
 */
#include <stddef.h>
#include <stdint.h>

#include "fletcher.h"
#include "lsdb.h"
#include "ospf.h"
#include "parse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ospf_header hdr;
    if (ospf_parse_header(data, size, &hdr) != VIGIA_OK)
        return 0;

    /* Exercise the header checksum path over attacker-chosen lengths. */
    (void)ospf_header_checksum_ok(data, size, &hdr);

    if (hdr.type == OSPF_TYPE_LSUPD) {
        lsdb *db = lsdb_new(1);
        if (!db)
            return 0;
        size_t cursor = 0;
        uint32_t remaining = 0;
        ospf_lsa lsa;
        /* Cap iterations so a huge declared count can't wedge the fuzzer. */
        for (int i = 0; i < 100000; i++) {
            int rc = ospf_lsu_next_lsa(data, size, &hdr, &cursor, &remaining,
                                       &lsa);
            if (rc != VIGIA_OK)
                break;
            (void)fletcher_lsa_verify(lsa.raw, lsa.raw_len);
            uint32_t ev = 0;
            lsdb_ingest(db, &lsa, (uint64_t)i, &ev);
        }
        lsdb_free(db);
    }

    /* Also treat the whole input as a single standalone LSA. */
    ospf_lsa one;
    if (ospf_parse_lsa(data, size, &one) == VIGIA_OK)
        (void)fletcher_lsa_verify(one.raw, one.raw_len);

    return 0;
}
