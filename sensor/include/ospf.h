/* SPDX-License-Identifier: Apache-2.0 */
/*
 * ospf.h — OSPFv2 (RFC 2328) wire-format constants and offsets.
 *
 * We deliberately do NOT use packed structs overlaid on the wire buffer.
 * All field access goes through the bounds-checked readers in parse.h, which
 * read big-endian integers byte by byte. This avoids unaligned-access and
 * strict-aliasing undefined behaviour, and keeps every read explicit.
 */
#ifndef VIGIA_OSPF_H
#define VIGIA_OSPF_H

#include <stdint.h>

/* IP protocol number carried in the IPv4 header for OSPF. */
#define OSPF_IP_PROTO 89

/* OSPFv2 common header, RFC 2328 A.3.1. Fixed 24 bytes. */
#define OSPF_HDR_LEN 24
#define OSPF_HDR_OFF_VERSION 0
#define OSPF_HDR_OFF_TYPE 1
#define OSPF_HDR_OFF_PKTLEN 2  /* uint16: whole OSPF packet incl. this header */
#define OSPF_HDR_OFF_ROUTERID 4
#define OSPF_HDR_OFF_AREAID 8
#define OSPF_HDR_OFF_CHECKSUM 12 /* uint16: standard IP checksum, see note */
#define OSPF_HDR_OFF_AUTYPE 14   /* uint16 */
#define OSPF_HDR_OFF_AUTH 16     /* 8 bytes of authentication data (16..23) */

#define OSPF_VERSION 2

/* Packet types, RFC 2328 A.3.1. */
typedef enum {
    OSPF_TYPE_HELLO = 1,
    OSPF_TYPE_DBDESC = 2,
    OSPF_TYPE_LSREQ = 3,
    OSPF_TYPE_LSUPD = 4, /* Link State Update — carries LSAs */
    OSPF_TYPE_LSACK = 5
} ospf_packet_type;

/* AuType values, RFC 2328 D.1 (and RFC 5709 for the cryptographic variant). */
typedef enum {
    OSPF_AUTH_NULL = 0,
    OSPF_AUTH_SIMPLE = 1,     /* cleartext password */
    OSPF_AUTH_CRYPTOGRAPHIC = 2 /* MD5 (RFC 2328) / HMAC-SHA (RFC 5709) */
} ospf_autype;

/*
 * The OSPF header checksum is the standard IP one's-complement checksum,
 * computed over the whole OSPF packet EXCEPT the 8-byte authentication field
 * (RFC 2328 D.4.3). When AuType is cryptographic, the checksum field is 0.
 */

/* Link State Update packet body, RFC 2328 A.3.5. */
#define OSPF_LSU_OFF_NUM_LSAS 0 /* uint32, relative to start of LSU body */
#define OSPF_LSU_HDR_LEN 4

/* LSA header, RFC 2328 A.4.1. Fixed 20 bytes. */
#define OSPF_LSA_HDR_LEN 20
#define OSPF_LSA_OFF_AGE 0       /* uint16, excluded from LS checksum */
#define OSPF_LSA_OFF_OPTIONS 2
#define OSPF_LSA_OFF_TYPE 3
#define OSPF_LSA_OFF_LSID 4      /* Link State ID, uint32 */
#define OSPF_LSA_OFF_ADVRTR 8    /* Advertising Router, uint32 */
#define OSPF_LSA_OFF_SEQ 12      /* LS sequence number, int32 */
#define OSPF_LSA_OFF_CHECKSUM 16 /* uint16, Fletcher over LSA minus age */
#define OSPF_LSA_OFF_LENGTH 18   /* uint16, whole LSA incl. 20-byte header */

/* LSA types, RFC 2328 A.4.1. */
typedef enum {
    OSPF_LSA_ROUTER = 1,
    OSPF_LSA_NETWORK = 2,
    OSPF_LSA_SUMMARY_NET = 3,
    OSPF_LSA_SUMMARY_ASBR = 4,
    OSPF_LSA_AS_EXTERNAL = 5,
    OSPF_LSA_NSSA_EXTERNAL = 7
} ospf_lsa_type;

/* Sequence-number space, RFC 2328 12.1.6. */
#define OSPF_INITIAL_SEQ ((int32_t)0x80000001)
#define OSPF_MAX_SEQ ((int32_t)0x7fffffff)

/* Age bounds, RFC 2328 — seconds. */
#define OSPF_MAX_AGE 3600
#define OSPF_LSA_REFRESH_TIME 1800

#endif /* VIGIA_OSPF_H */
