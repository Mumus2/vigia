# VIGIA attestation agent

Ed25519 origin attestations for OSPF LSAs (libsodium). For each LSA a router
originates, the agent signs the identity tuple

```
(adv_router, lsa_type, link_state_id, seq, sha256(LSA minus age))
```

over a fixed 58-byte domain-separated message (see `include/attest.h`), so the
C agent and the Python collector verify byte-identical input. Rationale for
Ed25519 over ECDSA: [`../docs/adr/0001-ed25519-over-ecdsa.md`](../docs/adr/0001-ed25519-over-ecdsa.md).

## Build & test

```sh
sudo apt-get install -y pkg-config libsodium-dev
make test     # unit tests + cross-check vs the sensor's SHA-256
make tools    # vigia-keygen, vigia-attest
```

## Use

```sh
./build/vigia-keygen -o router1           # -> router1.sk (0600), router1.pk
./build/vigia-attest -k router1.sk -i lsa.bin --self-check
# -> one JSON line: {"v":1,"adv":...,"digest":...,"pubkey":...,"sig":...}
```

`lsa.bin` is the raw bytes of one LSA (from the LS age field onward). In the lab
the agent is driven from FRR's originated LSAs; integration lives in `../lab/`.

## Key custody

`vigia-keygen` writes the secret key to disk (mode 0600) for lab convenience.
In production prefer a TPM-backed or memory-only key with rotation — see
[`../docs/SPEC.md`](../docs/SPEC.md) §8. A stolen router key is the main
documented limitation of VIGIA.
