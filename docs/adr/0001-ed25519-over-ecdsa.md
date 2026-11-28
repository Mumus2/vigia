# ADR 0001 — Ed25519 for attestation signatures, not ECDSA

**Status:** accepted
**Date:** 2026-11-28

## Context

Each router's attestation agent signs an LSA tuple. We need a signature scheme
for that. The realistic candidates are ECDSA (P-256) and Ed25519.

## Decision

Use **Ed25519** via libsodium (`crypto_sign_*`).

## Consequences

- **Deterministic nonces.** Ed25519 derives its per-signature nonce from the
  message and a hash of the secret key. There is no random `k` to misgenerate
  or reuse — exactly the failure that has leaked ECDSA private keys in the real
  world (Sony PS3, assorted Bitcoin wallets).
- **Small, fast.** 32-byte public keys, 64-byte signatures, fast batch
  verification — the collector may verify many attestations per second.
- **Fewer foot-guns.** libsodium exposes no curve/parameter selection, so we
  cannot pick a weak curve or a bad hash by accident.
- **Trade-off.** Ed25519 keys cannot be stored in every HSM/TPM profile that
  ECDSA P-256 can. Key custody is addressed separately (see SPEC §8); where a
  TPM only offers P-256, that deployment accepts the ECDSA nonce risk
  explicitly rather than silently.
