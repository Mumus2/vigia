/* SPDX-License-Identifier: Apache-2.0 */
/*
 * vigia-attest — produce a signed attestation for an LSA.
 *
 *   vigia-attest -k router1.sk -i lsa.bin [--self-check]
 *
 * `lsa.bin` holds the raw bytes of a single OSPF LSA (starting at the LS age
 * field), e.g. one a router has originated. The LSA is parsed with the sensor's
 * bounds-checked parser, the identity tuple is extracted, its body digest is
 * computed (sha256 over the LSA minus age), and the tuple is signed with the
 * router's Ed25519 secret key. The attestation is printed as one JSON line for
 * the collector to ingest.
 */
#define _GNU_SOURCE
#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "attest.h"
#include "ospf.h"
#include "parse.h"
#include "util.h"

int main(int argc, char **argv)
{
    const char *skfile = NULL, *lsafile = NULL;
    int self_check = 0;
    static struct option longopts[] = {
        {"self-check", no_argument, 0, 's'}, {0, 0, 0, 0}};
    int opt;
    while ((opt = getopt_long(argc, argv, "k:i:h", longopts, NULL)) != -1) {
        switch (opt) {
        case 'k': skfile = optarg; break;
        case 'i': lsafile = optarg; break;
        case 's': self_check = 1; break;
        default:
            fprintf(stderr, "usage: %s -k <sk> -i <lsa.bin> [--self-check]\n",
                    argv[0]);
            return 2;
        }
    }
    if (!skfile || !lsafile) {
        fprintf(stderr, "usage: %s -k <sk> -i <lsa.bin> [--self-check]\n",
                argv[0]);
        return 2;
    }
    if (attest_init() != 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    /* Load and hex-decode the secret key. */
    size_t sklen = 0;
    char *skhex = (char *)read_file(skfile, &sklen);
    if (!skhex || sklen < 2 * ATTEST_SK_LEN) {
        fprintf(stderr, "cannot read secret key %s\n", skfile);
        return 1;
    }
    uint8_t sk[ATTEST_SK_LEN];
    if (hex_decode(skhex, sk, ATTEST_SK_LEN) != 0) {
        fprintf(stderr, "secret key is not valid hex\n");
        return 1;
    }

    /* Load and parse the LSA. */
    size_t lsalen = 0;
    uint8_t *lsa = read_file(lsafile, &lsalen);
    if (!lsa) {
        fprintf(stderr, "cannot read LSA %s\n", lsafile);
        return 1;
    }
    ospf_lsa parsed;
    if (ospf_parse_lsa(lsa, lsalen, &parsed) != VIGIA_OK) {
        fprintf(stderr, "LSA failed to parse (malformed or truncated)\n");
        return 1;
    }

    attest_tuple t = {
        .adv_router = parsed.adv_router,
        .link_state_id = parsed.link_state_id,
        .seq = parsed.seq,
        .lsa_type = parsed.type,
    };
    if (attest_body_digest(parsed.raw, parsed.raw_len, t.digest) != 0) {
        fprintf(stderr, "LSA too short for digest\n");
        return 1;
    }

    uint8_t sig[ATTEST_SIG_LEN];
    if (attest_sign(&t, sk, sig) != 0) {
        fprintf(stderr, "signing failed\n");
        return 1;
    }

    uint8_t pk[ATTEST_PK_LEN];
    crypto_sign_ed25519_sk_to_pk(pk, sk);

    if (self_check && attest_verify(&t, pk, sig) != 1) {
        fprintf(stderr, "self-check FAILED: signature did not verify\n");
        return 1;
    }

    char adv[16], lsid[16], dighex[2 * ATTEST_DIGEST_LEN + 1];
    char pkhex[2 * ATTEST_PK_LEN + 1], sighex[2 * ATTEST_SIG_LEN + 1];
    id_to_dotted(t.adv_router, adv);
    id_to_dotted(t.link_state_id, lsid);
    hex_encode(t.digest, ATTEST_DIGEST_LEN, dighex);
    hex_encode(pk, ATTEST_PK_LEN, pkhex);
    hex_encode(sig, ATTEST_SIG_LEN, sighex);

    printf("{\"v\":1,\"adv\":\"%s\",\"lsa_type\":%u,\"lsid\":\"%s\","
           "\"seq\":%d,\"digest\":\"%s\",\"pubkey\":\"%s\",\"sig\":\"%s\"}\n",
           adv, t.lsa_type, lsid, t.seq, dighex, pkhex, sighex);
    return 0;
}
