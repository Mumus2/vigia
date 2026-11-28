# Roadmap & status

Honest view of what exists, what is stubbed, and what is not written yet.
Updated as components land.

## Legend
- ✅ implemented and tested
- 🟡 implemented, tests partial / Linux-only (built in CI)
- ⬜ not started

## Sensor (`sensor/`)
- ✅ OSPFv2 header + LSA parser, fully bounds-checked (`parse.c`)
- ✅ Fletcher / LS checksum (ISO 8473) incl. the forgeability demonstration (`fletcher.c`)
- ✅ Dependency-free SHA-256 for body digests (`sha256.c`)
- ✅ LSDB model + anomaly events: new identity/router, seq jump/regress,
  MaxAge, MaxSeq, disguised-LSA (`lsdb.c`)
- ✅ Unit tests under AddressSanitizer + UBSan (`tests/`)
- ✅ libFuzzer target for the parser (`fuzz/fuzz_parse.c`)
- 🟡 AF_PACKET capture + in-kernel classic BPF filter (`capture_linux.c`) — compiles, needs a live interface to exercise
- 🟡 Privilege drop + seccomp-bpf sandbox (`sandbox_linux.c`) — needs `libseccomp`, built in CI
- 🟡 `vigia-sensor` daemon emitting NDJSON observations (`sensor_main.c`)
- ⬜ Hardening disassembly recipe wired as a hard CI gate (partial: `tools/verify-hardening.sh`)

## Attestation agent (`attestation/`)
- ✅ Ed25519 signing of `(router-id, type, lsid, seq, SHA-256(body))` via libsodium (`attest.c`)
- ✅ Fixed 58-byte domain-separated signed message (C ⇄ Python compatible)
- ✅ `vigia-keygen`, `vigia-attest` tools; JSON attestation record
- ✅ Tests incl. cross-check that agent (libsodium) and sensor SHA-256 agree
- 🟡 Out-of-band transport to the collector (record format defined; wiring in `lab/`)
- ✅ Key custody discussion + options (TPM / memory-only / rotation) — SPEC §8, ADR 0001

## Collector + detection engine (`collector/`)
- ✅ MySQL schema (`lsa_observations`, `attestations`, `alerts`) + append-only triggers (`schema.sql`)
- ✅ Append-only log with `prev_hash` chaining (`storage.py`, SQLite reference backend)
- ✅ Merkle tree + inclusion/consistency proofs + signed root (RFC 6962) (`merkle.py`)
- ✅ Detection engine correlating observations against attestations (`detection.py`)
- ✅ Python attestation verify mirroring the C agent byte-for-byte (`attest.py`)
- ✅ 50 pytest cases, ruff + mypy clean; CI incl. C⇄Python compat check
- 🟡 Live MySQL backend adapter (schema shipped; app runs on SQLite today)

## Hardening (`hardening/`)
- ⬜ Config auditor: `passive-interface`, HMAC-SHA-256 auth (RFC 5709), port-security
- ⬜ HKDF per-link key-rotation daemon with overlapping key-chain lifetimes

## Lab (`lab/`)
- ✅ containerlab topology: 5 FRR routers, two areas (r3 ABR), access segment, attacker + sensor, mgmt=OOB (`topology.clab.yml`)
- ✅ FRR configs per router; r5 access port insecure on purpose (`configs/`)
- ✅ One-command bring-up / teardown (`up.sh`, `down.sh`)
- ✅ Attack forging library + guarded lab-only injector (`attacks/`), unit-tested in CI
- 🟡 Live end-to-end run (needs a Docker+containerlab host; not runnable in CI)

## Detection matrix (`docs/DETECTION-MATRIX.md`)
- ⬜ Per-attack results: detected? latency? false positives? + where VIGIA fails
