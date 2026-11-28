# SPDX-License-Identifier: Apache-2.0
"""Command-line entry point: ``python -m vigia_collector ...``"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from nacl.signing import SigningKey

from .detection import Detector
from .ingest import ingest_observations, load_attestations
from .storage import open_sqlite


def _load_registry(detector: Detector, path: str) -> int:
    """Registry file: lines of ``<router-id> <pubkey-hex>``."""
    n = 0
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rid, pk_hex = line.split()
        detector.register_router(rid, bytes.fromhex(pk_hex))
        n += 1
    return n


def cmd_ingest(args: argparse.Namespace) -> int:
    detector = Detector()
    if args.registry:
        _load_registry(detector, args.registry)
    store = open_sqlite(args.db) if args.db else open_sqlite()
    if args.attestations:
        acc, rej = load_attestations(
            Path(args.attestations).read_text().splitlines(), detector, store
        )
        print(f"attestations: {acc} accepted, {rej} rejected", file=sys.stderr)

    n_alerts = 0
    for alert in ingest_observations(sys.stdin, detector, store):
        print(alert.to_json())
        n_alerts += 1
    print(f"{n_alerts} alert(s); log size {store.size()}", file=sys.stderr)

    if args.sign_key:
        sk = SigningKey(bytes.fromhex(Path(args.sign_key).read_text().strip()))
        sth = store.sign_root(sk)
        print(
            json.dumps(
                {"size": sth.size, "root": sth.root.hex(), "sig": sth.sig.hex()}
            ),
            file=sys.stderr,
        )
    return 0


def cmd_verify_log(args: argparse.Namespace) -> int:
    store = open_sqlite(args.db)
    ok = store.verify_chain()
    print(f"chain intact: {ok}; size {store.size()}; root {store.root().hex()}")
    return 0 if ok else 1


def cmd_keygen(args: argparse.Namespace) -> int:
    sk = SigningKey.generate()
    Path(args.out + ".sk").write_text(bytes(sk).hex() + "\n")
    Path(args.out + ".pk").write_text(bytes(sk.verify_key).hex() + "\n")
    print(bytes(sk.verify_key).hex())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vigia-collector")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("ingest", help="process sensor observations from stdin")
    pi.add_argument("--registry", help="router-id -> pubkey-hex file")
    pi.add_argument("--attestations", help="NDJSON attestations file")
    pi.add_argument("--db", help="sqlite log path (default: in-memory)")
    pi.add_argument("--sign-key", help="collector Ed25519 sk hex file for STH")
    pi.set_defaults(func=cmd_ingest)

    pv = sub.add_parser("verify-log", help="verify the hash chain")
    pv.add_argument("--db", required=True)
    pv.set_defaults(func=cmd_verify_log)

    pk = sub.add_parser("keygen", help="generate a collector STH signing key")
    pk.add_argument("--out", required=True)
    pk.set_defaults(func=cmd_keygen)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
