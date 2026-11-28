# SPDX-License-Identifier: Apache-2.0
"""Python side of VIGIA attestation — must match ``attestation/include/attest.h``.

The collector verifies the Ed25519 signatures produced by the C agent. The
signed message is a fixed 58-byte, domain-separated, big-endian byte string;
this module reproduces it byte-for-byte so verification agrees with the agent.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

DOMAIN = b"VIGIA-ATT-v1\x00"  # 13 bytes, incl. trailing NUL (matches C)
MSG_LEN = len(DOMAIN) + 1 + 4 + 4 + 4 + 32  # == 58


def ip_to_u32(dotted: str) -> int:
    """Dotted quad -> big-endian u32, matching the C ``id_to_dotted`` inverse."""
    parts = dotted.split(".")
    if len(parts) != 4:
        raise ValueError(f"not a dotted quad: {dotted!r}")
    a, b, c, d = (int(x) for x in parts)
    for x in (a, b, c, d):
        if not 0 <= x <= 255:
            raise ValueError(f"octet out of range in {dotted!r}")
    return (a << 24) | (b << 16) | (c << 8) | d


def body_digest(lsa: bytes) -> bytes:
    """SHA-256 over the LSA minus its 2-byte LS age field (matches sensor+agent)."""
    if len(lsa) < 20:
        raise ValueError("LSA shorter than 20 bytes")
    return hashlib.sha256(lsa[2:]).digest()


def build_message(
    adv_router: int, lsa_type: int, link_state_id: int, seq: int, digest: bytes
) -> bytes:
    """Reproduce the C agent's canonical 58-byte signed message."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    return (
        DOMAIN
        + struct.pack(">B", lsa_type & 0xFF)
        + struct.pack(">I", link_state_id & 0xFFFFFFFF)
        + struct.pack(">I", adv_router & 0xFFFFFFFF)
        + struct.pack(">i", seq)  # signed 32-bit, big-endian
        + digest
    )


@dataclass(frozen=True)
class Attestation:
    """A parsed attestation record (as emitted by ``vigia-attest``)."""

    adv: str  # advertising router-id, dotted quad
    lsa_type: int
    lsid: str  # link-state-id, dotted quad
    seq: int
    digest: bytes  # 32 bytes
    pubkey: bytes  # 32 bytes
    sig: bytes  # 64 bytes

    @staticmethod
    def from_json(obj: dict) -> Attestation:
        return Attestation(
            adv=str(obj["adv"]),
            lsa_type=int(obj["lsa_type"]),
            lsid=str(obj["lsid"]),
            seq=int(obj["seq"]),
            digest=bytes.fromhex(obj["digest"]),
            pubkey=bytes.fromhex(obj["pubkey"]),
            sig=bytes.fromhex(obj["sig"]),
        )

    def message(self) -> bytes:
        return build_message(
            ip_to_u32(self.adv),
            self.lsa_type,
            ip_to_u32(self.lsid),
            self.seq,
            self.digest,
        )

    def verify(self) -> bool:
        """True iff the signature is valid under the record's own public key.

        This proves the record is internally consistent. Binding ``pubkey`` to
        the claimed ``adv`` router-id is the registry's job (see detection).
        """
        try:
            VerifyKey(self.pubkey).verify(self.message(), self.sig)
            return True
        except (BadSignatureError, ValueError):
            return False
