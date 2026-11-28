# SPDX-License-Identifier: Apache-2.0
"""Append-only, tamper-evident log.

Each entry stores ``prev_hash`` so the entries form a hash chain; on top of that
the store commits to all entry payloads with an RFC 6962 Merkle root, which the
collector signs to produce a Signed Tree Head (STH). See
``../docs/adr/0002-merkle-log.md``.

The reference backend here is :mod:`sqlite3` (stdlib) so tests and small
deployments need nothing extra. Production uses MySQL with the same logical
schema in ``schema.sql`` (which also installs triggers that reject UPDATE and
DELETE, enforcing append-only at the database). The Python layer never exposes
a mutator, so the log cannot be rewritten through this API.
"""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass

from . import merkle
from .models import LogEntry

ZERO_HASH = b"\x00" * 32


@dataclass(frozen=True)
class SignedTreeHead:
    size: int
    root: bytes
    sig: bytes  # Ed25519 signature over (size || root)


def _entry_hash(prev_hash: bytes, payload: bytes) -> bytes:
    return hashlib.sha256(prev_hash + payload).digest()


class AppendOnlyError(RuntimeError):
    """Raised if a chain/consistency invariant is violated."""


class LogStore:
    """Append-only log over a DB-API (sqlite3) connection."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS log_entries (
                seqno      INTEGER PRIMARY KEY,
                kind       TEXT NOT NULL,
                payload    BLOB NOT NULL,
                prev_hash  BLOB NOT NULL,
                entry_hash BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS signed_tree_heads (
                size INTEGER NOT NULL,
                root BLOB NOT NULL,
                sig  BLOB NOT NULL
            );
            """
        )
        self._conn.commit()

    # --- append-only write path -------------------------------------------
    def append(self, kind: str, payload: bytes) -> LogEntry:
        cur = self._conn.execute("SELECT COUNT(*) FROM log_entries")
        size = int(cur.fetchone()[0])
        prev_hash = ZERO_HASH
        if size > 0:
            row = self._conn.execute(
                "SELECT entry_hash FROM log_entries ORDER BY seqno DESC LIMIT 1"
            ).fetchone()
            prev_hash = bytes(row[0])
        entry_hash = _entry_hash(prev_hash, payload)
        self._conn.execute(
            "INSERT INTO log_entries (seqno, kind, payload, prev_hash, entry_hash)"
            " VALUES (?, ?, ?, ?, ?)",
            (size, kind, payload, prev_hash, entry_hash),
        )
        self._conn.commit()
        return LogEntry(size, kind, payload, prev_hash, entry_hash)

    # --- read path ---------------------------------------------------------
    def size(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0])

    def payloads(self) -> list[bytes]:
        rows = self._conn.execute(
            "SELECT payload FROM log_entries ORDER BY seqno ASC"
        ).fetchall()
        return [bytes(r[0]) for r in rows]

    def root(self) -> bytes:
        return merkle.merkle_root(self.payloads())

    def inclusion_proof(self, index: int) -> list[bytes]:
        return merkle.inclusion_proof(index, self.payloads())

    def consistency_proof(self, old_size: int) -> list[bytes]:
        return merkle.consistency_proof(old_size, self.payloads())

    def verify_chain(self) -> bool:
        """Recompute the prev_hash chain and confirm it is intact."""
        rows = self._conn.execute(
            "SELECT seqno, payload, prev_hash, entry_hash FROM log_entries"
            " ORDER BY seqno ASC"
        ).fetchall()
        prev = ZERO_HASH
        for i, (seqno, payload, prev_hash, entry_hash) in enumerate(rows):
            if int(seqno) != i:
                raise AppendOnlyError(f"seqno gap at {i}")
            if bytes(prev_hash) != prev:
                raise AppendOnlyError(f"prev_hash mismatch at {i}")
            expect = _entry_hash(prev, bytes(payload))
            if bytes(entry_hash) != expect:
                raise AppendOnlyError(f"entry_hash mismatch at {i}")
            prev = expect
        return True

    # --- signed tree head --------------------------------------------------
    def sign_root(self, signing_key) -> SignedTreeHead:  # nacl SigningKey
        size = self.size()
        root = self.root()
        sig = signing_key.sign(size.to_bytes(8, "big") + root).signature
        self._conn.execute(
            "INSERT INTO signed_tree_heads (size, root, sig) VALUES (?, ?, ?)",
            (size, root, sig),
        )
        self._conn.commit()
        return SignedTreeHead(size, root, sig)

    @staticmethod
    def verify_sth(verify_key, sth: SignedTreeHead) -> bool:  # nacl VerifyKey
        from nacl.exceptions import BadSignatureError

        try:
            verify_key.verify(
                sth.size.to_bytes(8, "big") + sth.root, sth.sig
            )
            return True
        except (BadSignatureError, ValueError):
            return False


def open_sqlite(path: str = ":memory:") -> LogStore:
    conn = sqlite3.connect(path)
    return LogStore(conn)
