# ADR 0003 — HKDF-derived per-link keys for OSPF authentication

**Status:** accepted
**Date:** 2026-11-28

## Context

The defensive hardening tooling rotates OSPF cryptographic-authentication keys
(RFC 5709, HMAC-SHA-256). The naive approach distributes one shared secret, or
a hand-managed secret per link. Both scale badly and leak badly: one disclosed
secret can compromise every adjacency that shares it.

## Decision

Derive each link's key with **HKDF** (RFC 5869) from a single master key:

```
K_link,epoch = HKDF(master, salt, info = link_id || epoch)
```

Rotate via OSPF **key chains** with overlapping send/accept lifetimes, so the
new key is accepted before it is sent and the old key stays valid briefly —
adjacencies never drop during a rollover.

## Consequences

- **Blast-radius containment.** Disclosing one link's derived key does not
  reveal the master or any other link's key (HKDF is one-way).
- **No manual secret sprawl.** Operators distribute/rotate one master; per-link
  keys are computed, not stored-and-shipped.
- **Clean rotation.** `info = link_id || epoch` makes every (link, epoch) key
  unique and reproducible by both ends from the same master.
- **Trade-off.** The master key becomes a single high-value target; it must live
  in strong custody (HSM/TPM or an offline derivation step). Compromise of the
  master is catastrophic and is called out as such.
