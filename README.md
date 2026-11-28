# VIGIA

[![ci](https://github.com/Mumus2/vigia/actions/workflows/ci.yml/badge.svg)](https://github.com/Mumus2/vigia/actions/workflows/ci.yml)

**V**erificação de **I**ntegridade do **G**rafo **I**GP com **A**testação —
origin validation for the OSPF control plane ("an RPKI for IGP").

> **Status:** early but end-to-end. All components have a first, tested
> implementation and every push is gated by CI (unit tests under
> ASan/UBSan, parser fuzzing, Ed25519 and Merkle tests, a C⇄Python
> cross-language check, and a reproducible detection matrix). See
> [`docs/ROADMAP.md`](docs/ROADMAP.md) for the exact per-component state,
> [`docs/SPEC.md`](docs/SPEC.md) for the design, and
> [`docs/DETECTION-MATRIX.md`](docs/DETECTION-MATRIX.md) for what VIGIA
> catches — and what it does not.

## The problem

OSPFv2 runs in many enterprise networks with no authentication, cleartext
passwords, or keyed MD5 (RFC 2328). Even where authentication is configured, it
only proves that whoever sent the packet knows the per-link key. **It does not
prove that the router that originated an LSA is who it claims to be.** A single
compromised router — or an access port on a VLAN where someone forgot
`passive-interface` — is enough to inject LSAs and redirect traffic.

The classic illustration is the **disguised LSA** (Nakibly et al., 2012), which
defeats OSPF's *fight-back*. Fight-back is the legitimate router's reaction when
it sees a forged LSA in its name: it re-originates the real LSA to overwrite the
forgery. The disguised LSA evades this because a router decides whether two LSAs
are "the same instance" using only the sequence number, the Fletcher checksum
and the age — never the body.

BGP has origin validation (RPKI). For IGP there is, in general, no open-source
equivalent. VIGIA aims at that gap.

## Architecture

| Component | Language | What it does |
|-----------|----------|--------------|
| **Sensor** (`sensor/`) | C | Passive capture of IP proto 89 via `AF_PACKET` with an in-kernel classic BPF filter; builds an independent copy of the LSDB. Privilege-dropped and `seccomp-bpf`-sandboxed. The most security-sensitive component — it parses untrusted data. |
| **Attestation agent** (`attestation/`) | C + libsodium | On each router, signs `(router-id, type, link-state-id, seq, SHA-256(body))` with Ed25519 and ships it out of band. |
| **Collector** (`collector/`) | Python + MySQL | Append-only, tamper-evident log (Certificate-Transparency style, RFC 6962): per-entry `prev_hash`, periodic signed Merkle root. |
| **Detection engine** (`collector/`) | Python | Correlates what the sensor sees against what routers attested. |
| **Hardening** (`hardening/`) | Python | Config auditor + HKDF per-link key-rotation daemon. |
| **Lab** (`lab/`) | containerlab + FRR | 5–7 FRR routers in two OSPF areas, access switch with VLANs/port-security, isolated attacker VLAN, out-of-band management VLAN. |

## What the detection engine looks for

- LSA with no matching attestation
- a new router-id appearing in the LSDB
- anomalous sequence-number jumps
- forged `MaxAge` / `MaxSeq` LSAs
- **a pair of LSAs with the same seq + Fletcher checksum but a different body**
  — the signature of a disguised LSA. The Fletcher checksum (ISO 8473) is
  implemented in [`sensor/`](sensor/) precisely to show *why it is trivial to
  forge a collision*: it detects transmission error, not tampering.

## Scope and honest limits

VIGIA is a new project. It has no users, stars or dependents, and any such
number here would be fabricated. The honest claims are in
[`docs/SPEC.md`](docs/SPEC.md) and the detection matrix
([`docs/DETECTION-MATRIX.md`](docs/DETECTION-MATRIX.md)), which also documents
**where VIGIA fails** — e.g. an attacker who owns a legitimate router and steals
its Ed25519 key. Key custody (TPM, memory-only keys, rotation) is discussed
there, not hand-waved.

The offensive side of this project is strictly the **reproduction of published
IGP attacks inside the isolated lab, to measure detection** (did the sensor
catch it, how fast, how many false positives). The lab has no route to the
outside world.

## Building

The algorithmic core builds anywhere with a C11 compiler:

```sh
cd sensor
make test        # unit tests, built with AddressSanitizer + UBSan
```

The Linux-only capture/sandbox layer and the libsodium attestation agent are
built and tested in CI on Ubuntu; see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
