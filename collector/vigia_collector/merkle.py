# SPDX-License-Identifier: Apache-2.0
"""RFC 6962 Merkle tree: tree hash, inclusion and consistency proofs.

The collector's append-only log commits to its contents with a signed Merkle
root. Merkle (rather than a bare hash chain) buys O(log n) inclusion proofs
("entry X is in the log") and consistency proofs ("the log only grew"), which
is what makes the log usable as incident evidence. See
``../docs/adr/0002-merkle-log.md``.

Hashing follows RFC 6962 §2.1 exactly:

* empty tree: ``SHA-256("")``
* leaf:       ``SHA-256(0x00 || data)``
* interior:   ``SHA-256(0x01 || left || right)``
"""

from __future__ import annotations

import hashlib

__all__ = [
    "hash_leaf",
    "hash_children",
    "merkle_root",
    "inclusion_proof",
    "consistency_proof",
    "verify_inclusion",
    "verify_consistency",
]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_leaf(data: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    return _sha256(b"\x00" + data)


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    return _sha256(b"\x01" + left + right)


def _largest_power_of_two_below(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(entries: list[bytes]) -> bytes:
    """Merkle Tree Hash (MTH) over a list of raw entries (RFC 6962 §2.1)."""
    n = len(entries)
    if n == 0:
        return _sha256(b"")
    if n == 1:
        return hash_leaf(entries[0])
    k = _largest_power_of_two_below(n)
    return hash_children(merkle_root(entries[:k]), merkle_root(entries[k:]))


def inclusion_proof(index: int, entries: list[bytes]) -> list[bytes]:
    """Audit path proving ``entries[index]`` is in the tree (RFC 6962 §2.1.1)."""
    n = len(entries)
    if not 0 <= index < n:
        raise IndexError("index out of range")
    if n == 1:
        return []
    k = _largest_power_of_two_below(n)
    if index < k:
        return inclusion_proof(index, entries[:k]) + [merkle_root(entries[k:])]
    return inclusion_proof(index - k, entries[k:]) + [merkle_root(entries[:k])]


def consistency_proof(m: int, entries: list[bytes]) -> list[bytes]:
    """Proof that the size-``m`` prefix is consistent with the full tree."""
    n = len(entries)
    if not 0 < m <= n:
        raise ValueError("require 0 < m <= len(entries)")
    return _subproof(m, entries, True)


def _subproof(m: int, entries: list[bytes], b: bool) -> list[bytes]:
    n = len(entries)
    if m == n:
        return [] if b else [merkle_root(entries)]
    k = _largest_power_of_two_below(n)
    if m <= k:
        return _subproof(m, entries[:k], b) + [merkle_root(entries[k:])]
    return _subproof(m - k, entries[k:], False) + [merkle_root(entries[:k])]


def verify_inclusion(
    leaf_hash: bytes, index: int, size: int, proof: list[bytes], root: bytes
) -> bool:
    """Verify an inclusion proof (RFC 6962 §2.1.1 verification)."""
    if index >= size:
        return False
    fn, sn = index, size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False  # proof longer than the tree is tall
        if (fn & 1) or (fn == sn):
            r = hash_children(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: list[bytes],
) -> bool:
    """Verify a consistency proof between two tree sizes (RFC 6962 §2.1.2)."""
    if old_size < 0 or new_size < old_size:
        return False
    if old_size == 0:
        return True  # every tree is consistent with the empty tree
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root

    node = old_size - 1
    last = new_size - 1
    while node & 1:
        node >>= 1
        last >>= 1

    p = list(proof)
    if node:
        if not p:
            return False
        old_hash = new_hash = p.pop(0)
    else:
        old_hash = new_hash = old_root

    while node:
        if node & 1:
            if not p:
                return False
            nxt = p.pop(0)
            old_hash = hash_children(nxt, old_hash)
            new_hash = hash_children(nxt, new_hash)
        elif node < last:
            if not p:
                return False
            nxt = p.pop(0)
            new_hash = hash_children(new_hash, nxt)
        node >>= 1
        last >>= 1

    while last:
        if not p:
            return False
        nxt = p.pop(0)
        new_hash = hash_children(new_hash, nxt)
        last >>= 1

    return len(p) == 0 and old_hash == old_root and new_hash == new_root
