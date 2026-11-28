/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parse.h — bounds-checked parser for OSPFv2 packets and LSAs.
 *
 * Threat model: the input buffer is attacker-controlled. Every field read is
 * checked against the available length BEFORE the read. Lengths declared in
 * the wire data (OSPF packet length, LSA length, LSU LSA count) are treated as
 * claims to be validated, never trusted. No function in this unit allocates;
 * all parsed views borrow from the caller's buffer.
 */
#ifndef VIGIA_PARSE_H
#define VIGIA_PARSE_H

#include <stddef.h>
#include <stdint.h>

#include "ospf.h"

/* Result codes. Negative = rejected input; 0 = OK. */
typedef enum {
    VIGIA_OK = 0,
    VIGIA_ERR_TOO_SHORT = -1,     /* buffer shorter than a required field */
    VIGIA_ERR_BAD_VERSION = -2,
    VIGIA_ERR_BAD_TYPE = -3,
    VIGIA_ERR_LENGTH_MISMATCH = -4, /* declared length inconsistent w/ buffer */
    VIGIA_ERR_BAD_CHECKSUM = -5,
    VIGIA_ERR_TRUNCATED_LSA = -6,
    VIGIA_ERR_LSA_TOO_SHORT = -7  /* declared LSA length < 20 */
} vigia_result;

/* Parsed OSPF common header, in host byte order. */
typedef struct {
    uint8_t version;
    uint8_t type;        /* ospf_packet_type */
    uint16_t packet_len; /* declared, already validated <= buffer */
    uint32_t router_id;
    uint32_t area_id;
    uint16_t checksum;
    uint16_t autype;
    /* authentication data: 8 bytes at base + OSPF_HDR_OFF_AUTH */
} ospf_header;

/* Parsed LSA header, in host byte order, plus a borrowed view of the LSA. */
typedef struct {
    uint16_t age;
    uint8_t options;
    uint8_t type;        /* ospf_lsa_type */
    uint32_t link_state_id;
    uint32_t adv_router;
    int32_t seq;         /* signed per RFC 2328 12.1.6 */
    uint16_t checksum;   /* declared Fletcher checksum */
    uint16_t length;     /* declared full LSA length, validated */
    const uint8_t *raw;  /* borrows: start of the LSA (age field) */
    size_t raw_len;      /* == length, the validated byte span of `raw` */
} ospf_lsa;

/* Big-endian readers. Each checks (off + N) <= len before touching memory. */
int vigia_read_u8(const uint8_t *buf, size_t len, size_t off, uint8_t *out);
int vigia_read_u16(const uint8_t *buf, size_t len, size_t off, uint16_t *out);
int vigia_read_u32(const uint8_t *buf, size_t len, size_t off, uint32_t *out);

/*
 * Parse and validate the OSPF common header.
 *
 * Checks: buffer >= 24; version == 2; type in 1..5; declared packet_len in
 * [24, len]. Does NOT verify the IP-style checksum (do that with
 * ospf_header_checksum_ok, which needs the covered span). On success fills
 * `out` and returns VIGIA_OK; otherwise returns a negative vigia_result and
 * leaves `out` unspecified.
 */
int ospf_parse_header(const uint8_t *buf, size_t len, ospf_header *out);

/*
 * Verify the OSPF header's one's-complement checksum over
 * [0, packet_len) with the 8-byte auth field (offset 20..27) treated as zero,
 * per RFC 2328 D.4.3. `buf`/`len` is the whole captured OSPF packet; `hdr`
 * must already be validated. Returns 1 if valid, 0 otherwise.
 *
 * Note: when hdr->autype == OSPF_AUTH_CRYPTOGRAPHIC the on-wire checksum is 0
 * and this returns 1 only if the computed checksum is also 0 — callers that
 * care should branch on autype.
 */
int ospf_header_checksum_ok(const uint8_t *buf, size_t len,
                            const ospf_header *hdr);

/*
 * Iterate the LSAs in a Link State Update packet.
 *
 * `buf`/`len` is the whole OSPF packet; `hdr` must be a validated header with
 * type == OSPF_TYPE_LSUPD. The iterator state `*cursor` must be initialised to
 * 0 before the first call. Each call fills `out` with the next LSA (validating
 * its declared length against the remaining bytes and against the LSU count)
 * and advances the cursor.
 *
 * Returns:
 *   VIGIA_OK                 — one LSA parsed into `out`
 *   1                        — no more LSAs (clean end)
 *   negative vigia_result    — malformed; iteration must stop
 */
int ospf_lsu_next_lsa(const uint8_t *buf, size_t len, const ospf_header *hdr,
                      size_t *cursor, uint32_t *remaining, ospf_lsa *out);

/*
 * Parse a standalone LSA header from `buf[0..len)` (e.g. from an LS Ack or a
 * DB Description). Validates declared length >= 20 and <= len. Fills `out`
 * (raw borrows `buf`). Returns VIGIA_OK or a negative vigia_result.
 */
int ospf_parse_lsa(const uint8_t *buf, size_t len, ospf_lsa *out);

#endif /* VIGIA_PARSE_H */
