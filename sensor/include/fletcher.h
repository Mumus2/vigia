/* SPDX-License-Identifier: Apache-2.0 */
/*
 * fletcher.h — Fletcher checksum (ISO 8473 / RFC 1008) as used for the OSPF
 * LS checksum (RFC 2328 A.4.1 and Appendix on checksum calculation).
 *
 * This is implemented for two reasons:
 *   1. To verify the LS checksum of captured LSAs independently of any OS.
 *   2. To demonstrate, in code and in tests, WHY the Fletcher checksum is
 *      trivial to forge: it is an error-detecting code, not a MAC. Two
 *      different LSA bodies can be made to share the same checksum (and the
 *      same sequence number), which is exactly the disguised-LSA condition.
 *
 * The LS checksum covers the entire LSA EXCEPT the first two bytes (LS age),
 * so that age can be aged without recomputing the checksum (RFC 2328 A.4.1).
 */
#ifndef VIGIA_FLETCHER_H
#define VIGIA_FLETCHER_H

#include <stddef.h>
#include <stdint.h>

/*
 * Verify the LS checksum of an LSA.
 *
 * `lsa` points at the start of the LSA (the LS age field). `len` is the full
 * LSA length in bytes, which MUST be >= OSPF_LSA_HDR_LEN. The checksum is run
 * over bytes [2, len) (i.e. skipping the 2-byte age). For a valid LSA the
 * ISO-8473 residual (C0, C1) is (0, 0).
 *
 * Returns 1 if the checksum is valid, 0 otherwise. Returns 0 on any invalid
 * length rather than reading out of bounds.
 */
int fletcher_lsa_verify(const uint8_t *lsa, size_t len);

/*
 * Compute the LS checksum field for an LSA that does not yet have one.
 *
 * `lsa` points at the LSA; `len` is the full length. The 2-byte checksum field
 * at OSPF_LSA_OFF_CHECKSUM must be zero on entry. Returns the 16-bit checksum
 * value to store (in host byte order; store it big-endian). Returns 0 and sets
 * no state on invalid length — callers constructing LSAs control `len`.
 *
 * This mirrors the RFC 1008 "generate check octets" procedure specialised to
 * the OSPF layout (checksum field at a fixed offset within the covered range).
 */
uint16_t fletcher_lsa_compute(const uint8_t *lsa, size_t len);

/*
 * Raw Fletcher-16 over an arbitrary buffer, returning the (C0, C1) pair packed
 * as (C1 << 8) | C0. Exposed for tests and for the disguised-LSA collision
 * demonstration. Not OSPF-specific.
 */
uint16_t fletcher16(const uint8_t *data, size_t len);

#endif /* VIGIA_FLETCHER_H */
