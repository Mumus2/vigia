# VIGIA collector

Tamper-evident log + OSPF LSA origin-validation detection engine.

## What it does

1. **Ingests** sensor observations (NDJSON) and out-of-band attestations.
2. **Detects**: an observed LSA is legitimate only if a *valid* attestation
   exists for its exact `(router-id, type, link-state-id, seq, body-digest)`,
   signed by the key registered for that router-id. Otherwise it raises an
   alert. Disguised LSAs are caught because matching requires the **body
   digest**, not the forgeable Fletcher checksum.
3. **Commits**: every observation, attestation and alert goes into an
   append-only, hash-chained log whose contents are committed with an RFC 6962
   Merkle root and signed as a Signed Tree Head — usable as incident evidence.

## Modules

| Module | Role |
|--------|------|
| `merkle.py` | RFC 6962 tree hash + inclusion/consistency proofs |
| `attest.py` | Python mirror of the C agent's signed message; Ed25519 verify (PyNaCl) |
| `storage.py` | append-only hash-chained log + signed Merkle roots (SQLite ref backend) |
| `detection.py` | the rules engine |
| `ingest.py` / `cli.py` | streaming glue + `vigia-collector` CLI |

The MySQL production schema (with append-only triggers) is in
[`schema.sql`](schema.sql); the Python reference store uses SQLite so tests and
small deployments need nothing extra.

## Develop

```sh
cd collector
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
ruff check vigia_collector tests && mypy vigia_collector && pytest -q
```

## Run

```sh
# registry.txt: lines of "<router-id> <pubkey-hex>" (from vigia-keygen)
vigia-sensor -i eth0 | vigia-collector ingest \
    --registry registry.txt --attestations atts.ndjson --db vigia.db
vigia-collector verify-log --db vigia.db
```
