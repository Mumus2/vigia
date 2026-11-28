# SPDX-License-Identifier: Apache-2.0
"""HKDF per-link OSPF key derivation + rotating FRR key-chain generation.

Each link gets an independent key derived from one master with HKDF-SHA256
(RFC 5869), ``info = link_id || epoch``. Disclosing one link's key reveals
neither the master nor any other link's key, and keys are reproducible by both
ends from the same master — no manual secret distribution. Rationale:
``../../docs/adr/0003-hkdf-per-link-keys.md``.

Rotation uses FRR key chains with **overlapping** accept windows so a new key is
accepted before it is sent and the old key stays valid briefly — adjacencies
never drop across a rollover.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac

_HASH = hashlib.sha256
_HLEN = 32


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * _HLEN
    return hmac.new(salt, ikm, _HASH).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * _HLEN:
        raise ValueError("length too large for HKDF-SHA256")
    t = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), _HASH).digest()
        okm += t
        counter += 1
    return okm[:length]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = _HLEN) -> bytes:
    """RFC 5869 HKDF-SHA256."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def derive_link_key(
    master: bytes, link_id: str, epoch: int, salt: bytes = b"VIGIA-OSPF-HKDF"
) -> bytes:
    """32-byte key for (link_id, epoch). Deterministic from the master."""
    info = link_id.encode() + b"|epoch=" + str(epoch).encode()
    return hkdf(master, salt, info, _HLEN)


def current_epoch(now: _dt.datetime, period_seconds: int, anchor: _dt.datetime) -> int:
    return int((now - anchor).total_seconds() // period_seconds)


def _fmt(t: _dt.datetime) -> str:
    # FRR lifetime literal, e.g. "00:00:00 Jan 01 2026"
    return t.strftime("%H:%M:%S %b %d %Y")


def generate_keychain(
    link_id: str,
    master: bytes,
    epochs: list[int],
    period_seconds: int,
    overlap_seconds: int,
    anchor: _dt.datetime,
    salt: bytes = b"VIGIA-OSPF-HKDF",
) -> str:
    """Emit an FRR ``key chain`` for the given epochs with overlapping accept
    windows (HMAC-SHA-256). Key id == epoch number."""
    name = f"KC-{link_id}"
    lines = [f"key chain {name}"]
    for e in epochs:
        key = derive_link_key(master, link_id, e, salt).hex()
        send_start = anchor + _dt.timedelta(seconds=e * period_seconds)
        send_end = anchor + _dt.timedelta(seconds=(e + 1) * period_seconds)
        accept_start = send_start - _dt.timedelta(seconds=overlap_seconds)
        accept_end = send_end + _dt.timedelta(seconds=overlap_seconds)
        lines += [
            f" key {e}",
            f"  key-string {key}",
            "  cryptographic-algorithm hmac-sha-256",
            f"  send-lifetime {_fmt(send_start)} {_fmt(send_end)}",
            f"  accept-lifetime {_fmt(accept_start)} {_fmt(accept_end)}",
        ]
    lines.append("!")
    return "\n".join(lines) + "\n"


def interface_binding(iface: str, link_id: str) -> str:
    """The interface stanza that activates the key chain for this link."""
    return (
        f"interface {iface}\n"
        f" ip ospf authentication key-chain KC-{link_id}\n"
        "!\n"
    )
