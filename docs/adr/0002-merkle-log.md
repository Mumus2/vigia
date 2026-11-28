# ADR 0002 — Merkle log, not a plain hash chain

**Status:** accepted
**Date:** 2026-11-28

## Context

The collector keeps a tamper-evident record of observations, attestations and
alerts. A plain hash chain (each entry stores `prev_hash`) already makes
undetected mid-stream edits hard. But the log is meant to be *evidence*: a
third party should be able to check specific claims cheaply.

## Decision

Keep the per-entry `prev_hash` chain **and** build a **Merkle tree** over the
entries, computing and signing a Merkle root every N entries (Certificate
Transparency, RFC 6962, style).

## Consequences

- **Inclusion proofs in O(log n).** "Entry X is in the log as of signed root R"
  is provable with ~log₂(n) hashes, without shipping or reprocessing the whole
  log.
- **Consistency proofs in O(log n).** "The log only ever grew (append-only)
  between roots R₁ and R₂" is likewise provable cheaply — this is what stops a
  collector operator from quietly rewriting history.
- **Signed roots pin the state.** A root signed with the collector key is a
  compact, publishable commitment; auditors keep roots, not the whole log.
- **Trade-off.** More code and CPU than a bare chain, and the tree must be
  rebuilt/extended carefully. Justified because the log's purpose is to be
  trusted during an incident, exactly when "trust me, I didn't edit it" fails.
