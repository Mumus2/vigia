# SPDX-License-Identifier: Apache-2.0
"""``python -m vigia_hardening`` — audit configs and generate rotating keys."""

from __future__ import annotations

import argparse
import datetime as _dt
import sys
from pathlib import Path

from .auditor import audit, parse_frr_config
from .hkdf_rotate import current_epoch, generate_keychain, interface_binding


def cmd_audit(args: argparse.Namespace) -> int:
    model = parse_frr_config(Path(args.config).read_text())
    access = set(args.access) if args.access else None
    findings = audit(model, access_override=access)
    if not findings:
        print(f"{args.config}: OK — no hardening findings")
        return 0
    worst = 0
    for f in findings:
        print(f"[{f.severity:8}] {f.where}: {f.issue}\n            -> {f.recommendation}")
        if f.severity == "critical":
            worst = 1
    return worst if args.strict else 0


def cmd_rotate(args: argparse.Namespace) -> int:
    master = bytes.fromhex(Path(args.master_file).read_text().strip())
    anchor = _dt.datetime(2026, 1, 1, 0, 0, 0)
    now = _dt.datetime.now(_dt.UTC).replace(tzinfo=None)
    e = current_epoch(now, args.period, anchor)
    # current + the next pre-positioned epoch for hitless rollover
    epochs = [e, e + 1]
    out = generate_keychain(
        args.link, master, epochs, args.period, args.overlap, anchor
    )
    out += interface_binding(args.iface, args.link)
    if args.out:
        Path(args.out).write_text(out)
        print(f"wrote {args.out} (epochs {epochs})", file=sys.stderr)
    else:
        print(out, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vigia-hardening")
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("audit", help="audit an FRR config")
    pa.add_argument("config")
    pa.add_argument("--access", nargs="*", help="interfaces to treat as access")
    pa.add_argument("--strict", action="store_true", help="exit 1 on critical")
    pa.set_defaults(func=cmd_audit)

    pr = sub.add_parser("rotate", help="emit a rotating FRR key chain for a link")
    pr.add_argument("--link", required=True, help="stable link id, e.g. r4-r5")
    pr.add_argument("--iface", required=True)
    pr.add_argument("--master-file", required=True, help="hex master key file")
    pr.add_argument("--period", type=int, default=86400, help="seconds per epoch")
    pr.add_argument("--overlap", type=int, default=3600, help="accept overlap seconds")
    pr.add_argument("--out")
    pr.set_defaults(func=cmd_rotate)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
