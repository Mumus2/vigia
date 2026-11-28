/* SPDX-License-Identifier: Apache-2.0 */
/*
 * vigia-keygen — generate an Ed25519 attestation keypair for a router.
 *
 *   vigia-keygen -o router1
 *
 * Writes:
 *   router1.sk   secret key, 64 bytes hex, mode 0600
 *   router1.pk   public key, 32 bytes hex
 * and prints the public key hex to stdout for registration at the collector.
 *
 * Key custody: this writes the secret key to disk for lab use. In production
 * prefer a TPM-backed or memory-only key; see docs/SPEC.md §8 and ADR 0001.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "attest.h"
#include "util.h"

static int write_hex_file(const char *path, const uint8_t *data, size_t n,
                          int mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0)
        return -1;
    char hex[2 * ATTEST_SK_LEN + 2];
    hex_encode(data, n, hex);
    size_t len = strlen(hex);
    hex[len++] = '\n';
    int ok = (write(fd, hex, len) == (ssize_t)len) ? 0 : -1;
    close(fd);
    return ok;
}

int main(int argc, char **argv)
{
    const char *out = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "o:h")) != -1) {
        if (opt == 'o')
            out = optarg;
        else {
            fprintf(stderr, "usage: %s -o <name>\n", argv[0]);
            return 2;
        }
    }
    if (!out) {
        fprintf(stderr, "usage: %s -o <name>\n", argv[0]);
        return 2;
    }
    if (attest_init() != 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    uint8_t pk[ATTEST_PK_LEN], sk[ATTEST_SK_LEN];
    if (attest_keypair(pk, sk) != 0) {
        fprintf(stderr, "keypair generation failed\n");
        return 1;
    }

    char skpath[512], pkpath[512];
    snprintf(skpath, sizeof skpath, "%s.sk", out);
    snprintf(pkpath, sizeof pkpath, "%s.pk", out);

    if (write_hex_file(skpath, sk, ATTEST_SK_LEN, 0600) != 0) {
        perror("write secret key");
        return 1;
    }
    if (write_hex_file(pkpath, pk, ATTEST_PK_LEN, 0644) != 0) {
        perror("write public key");
        return 1;
    }

    char pkhex[2 * ATTEST_PK_LEN + 1];
    hex_encode(pk, ATTEST_PK_LEN, pkhex);
    printf("%s\n", pkhex);
    fprintf(stderr, "wrote %s (0600) and %s\n", skpath, pkpath);
    return 0;
}
