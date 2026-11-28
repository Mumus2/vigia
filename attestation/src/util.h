/* SPDX-License-Identifier: Apache-2.0 */
/* Small helpers shared by the attestation CLI tools. */
#ifndef VIGIA_ATTEST_UTIL_H
#define VIGIA_ATTEST_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static inline void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = H[in[i] >> 4];
        out[i * 2 + 1] = H[in[i] & 0xf];
    }
    out[n * 2] = 0;
}

/* Decode exactly `n` bytes from a 2n-char hex string. Returns 0 on success. */
static inline int hex_decode(const char *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int hi = -1, lo = -1;
        char c = in[i * 2], d = in[i * 2 + 1];
        if (c >= '0' && c <= '9') hi = c - '0';
        else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') hi = c - 'A' + 10;
        if (d >= '0' && d <= '9') lo = d - '0';
        else if (d >= 'a' && d <= 'f') lo = d - 'a' + 10;
        else if (d >= 'A' && d <= 'F') lo = d - 'A' + 10;
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

/* OSPF 32-bit id as a dotted quad, big-endian by convention. */
static inline void id_to_dotted(uint32_t id, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", (id >> 24) & 0xff, (id >> 16) & 0xff,
             (id >> 8) & 0xff, id & 0xff);
}

/* Read a whole file into a malloc'd buffer. Caller frees. Returns NULL on
 * error; on success *len holds the byte count. */
static inline uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = malloc((size_t)sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (rd != (size_t)sz) { free(buf); return NULL; }
    *len = rd;
    return buf;
}

#endif /* VIGIA_ATTEST_UTIL_H */
