# VIGIA — technical specification

> Living document. Sections are filled as components land; see
> [`ROADMAP.md`](ROADMAP.md) for status. Where a design choice has a trade-off,
> the reasoning lives in [`adr/`](adr/).

## 1. Goal and non-goals

**Goal.** Give an OSPFv2 domain an *origin-validation* property analogous to
RPKI for BGP: an LSA observed on the wire is considered legitimate only if the
router that owns its `advertising-router` id has produced a signed attestation
for that exact LSA instance. Everything else is surfaced as an alert, with
enough tamper-evident evidence to survive an incident review.

**Non-goals.**
- VIGIA does not modify or inject OSPF traffic. It is strictly passive plus an
  out-of-band attestation side-channel.
- It is not a replacement for OSPF authentication (RFC 5709). It is a detection
  and evidence layer that assumes authentication can be absent or defeated.
- It does not attempt to stop an attack in progress. Response (e.g. isolating a
  port) is left to the operator and the hardening tooling.

## 2. Threat model

| Adversary capability | In scope? | VIGIA's answer |
|---|---|---|
| Host on an access VLAN, no OSPF key | yes | Forged adjacency / LSA has no attestation → alert. |
| Host that has learned the link key (MD5/simple) | yes | Still cannot forge an attestation → alert. |
| MaxAge / MaxSeq flush forgery | yes | Detected as anomalous instance; attestation absent. |
| Disguised LSA (same seq+checksum, different body) | yes | Body **digest** mismatch is the trigger, not checksum. |
| Attacker who fully owns a legitimate router **and** its Ed25519 key | **partially** | Can mint valid attestations for that router-id. VIGIA bounds the damage to that one identity and flags cross-identity anomalies; see §8 and the detection matrix. Key custody (TPM, memory-only, rotation) is the mitigation. |
| Attacker on the out-of-band management plane | no | Assumed isolated; its compromise is a separate, higher-severity event. |

## 3. Components and data flow

```
         OSPF (IP proto 89)                         out-of-band mgmt VLAN
  router ───────────────────► access switch              ▲
    │                               │                     │ signed attestations
    │ FRR + attestation agent ──────┼─────────────────────┘
    │                               ▼
    │                         ┌───────────┐  NDJSON obs   ┌─────────────┐
    └──── SPAN / passive tap ─►  sensor(C) ├──────────────►  collector   │
                              └───────────┘               │  (MySQL +   │
                                                          │   Merkle)   │
                                                          └──────┬──────┘
                                                                 ▼
                                                          detection engine
                                                                 ▼
                                                               alerts
```

## 4. Sensor

See `sensor/`. Security-critical because it parses attacker-controlled bytes.

- **Capture.** `AF_PACKET`/`SOCK_DGRAM` bound to IPv4, with a *classic BPF*
  program attached in the kernel (`SO_ATTACH_FILTER`) that accepts only IP
  protocol 89. Non-OSPF traffic never reaches user space.
- **Parsing.** Every field read is bounds-checked against the captured length
  *before* the read (`parse.c`). Lengths declared in the wire data (OSPF packet
  length, LSA length, LSU LSA count) are validated, never trusted. No heap use
  in the parse path; parsed views borrow the capture buffer.
- **Confinement.** The socket needs `CAP_NET_RAW`; immediately after opening it
  the process drops all capabilities and root (`setgroups`/`setgid`/`setuid`,
  `NO_NEW_PRIVS`) and enters a `seccomp-bpf` allow-list (`recvfrom`, `read`,
  `write`, `close`, `exit*`, `rt_sigreturn`, `nanosleep*`, `brk`). A parser
  exploit lands in a near-inert process.
- **Definition of done (release gate).** The parser must survive libFuzzer +
  ASan + UBSan with zero findings; the hardened binary must pass
  `tools/verify-hardening.sh`.

### 4.1 Observation record (sensor → collector)

One NDJSON object per LSA, on stdout:

```json
{"t":12,"src":"10.0.0.1","area":"0.0.0.0","lsa_type":1,
 "lsid":"10.0.0.1","adv":"10.0.0.1","seq":-2147483646,"age":20,
 "cksum":52883,"cksum_ok":true,
 "digest":"<hex sha256 of LSA minus age>","events":<bitmask>}
```

`t` is a monotonic logical counter (wall-clock stamping is the collector's job,
keeping the sandbox free of clock syscalls). `events` is the OR of the
`lsdb_event_flags` the sensor raised for this instance. `digest` is SHA-256 over
the LSA **excluding** the 2-byte LS age — identical to what the attestation
agent signs.

## 5. Attestation (planned — see ROADMAP)

For each LSA a router originates, its agent signs the tuple
`(router_id, lsa_type, link_state_id, seq, sha256_body)` with **Ed25519**
(libsodium). Rationale in [`adr/0001-ed25519-over-ecdsa.md`](adr/0001-ed25519-over-ecdsa.md):
deterministic (no nonce to reuse), fast verification, 32-byte keys, no unsafe
parameter choices.

## 6. Collector & tamper-evident log (planned)

Three MySQL tables — `lsa_observations`, `attestations`, `alerts` — feed an
append-only log: each entry stores `prev_hash = H(prev_entry || this_entry)`,
and every N entries the collector computes a Merkle root and signs it
(Certificate-Transparency style, RFC 6962). Merkle rather than a plain hash
chain so inclusion and append-only (consistency) can be proven in O(log n) — see
[`adr/0002-merkle-log.md`](adr/0002-merkle-log.md).

## 7. Detection engine (planned)

Correlates observations against attestations and raises:
`LSA_WITHOUT_ATTESTATION`, `NEW_ROUTER_ID`, `SEQ_ANOMALY`,
`MAXAGE_FORGERY`, `MAXSEQ_FORGERY`, `DISGUISED_LSA`. The disguised-LSA rule keys
on the **body digest**, because the Fletcher checksum is forgeable (demonstrated
in `sensor/tests/test_fletcher.c`).

## 8. Known limits

- **Stolen router key.** An attacker owning a router and its signing key can
  mint valid attestations for that router-id. VIGIA cannot distinguish this from
  the legitimate router. Mitigations: TPM-backed keys, memory-only keys,
  frequent rotation, and cross-checks (a router attesting LSAs for *links it
  has no business advertising* is still anomalous). Quantified in the detection
  matrix.
- **Passive vantage.** VIGIA sees only what its tap sees. Topologies where the
  attacker and victim share no observed segment are blind spots; the lab
  documents them.
- **No prevention.** Detection ≠ mitigation; response is out of scope.

## 9. References

- RFC 2328 — OSPF Version 2
- RFC 5709 — OSPFv2 HMAC-SHA Cryptographic Authentication
- RFC 6962 — Certificate Transparency
- RFC 5869 — HKDF
- ISO 8473 / RFC 1008 — Fletcher checksum
- Nakibly, Kirshon, Gonikman, Boneh — *Persistent OSPF Attacks* (NDSS 2012)
