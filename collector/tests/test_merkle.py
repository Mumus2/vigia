# SPDX-License-Identifier: Apache-2.0
import hashlib

import pytest

from vigia_collector import merkle


def test_empty_and_single():
    assert merkle.merkle_root([]) == hashlib.sha256(b"").digest()
    assert merkle.merkle_root([b"x"]) == merkle.hash_leaf(b"x")


@pytest.mark.parametrize("n", range(1, 17))
def test_inclusion_proofs_all_indices(n):
    entries = [f"entry-{i}".encode() for i in range(n)]
    root = merkle.merkle_root(entries)
    for i in range(n):
        proof = merkle.inclusion_proof(i, entries)
        leaf = merkle.hash_leaf(entries[i])
        assert merkle.verify_inclusion(leaf, i, n, proof, root)
        # Wrong leaf must fail.
        assert not merkle.verify_inclusion(
            merkle.hash_leaf(b"wrong"), i, n, proof, root
        )


@pytest.mark.parametrize("n", range(2, 17))
def test_consistency_proofs_all_prefixes(n):
    entries = [f"e{i}".encode() for i in range(n)]
    new_root = merkle.merkle_root(entries)
    for m in range(1, n + 1):
        old_root = merkle.merkle_root(entries[:m])
        proof = merkle.consistency_proof(m, entries)
        assert merkle.verify_consistency(m, n, old_root, new_root, proof)
        # A corrupted old root must fail.
        bad = bytes([old_root[0] ^ 0xFF]) + old_root[1:]
        assert not merkle.verify_consistency(m, n, bad, new_root, proof)


def test_consistency_rejects_shrink():
    entries = [b"a", b"b", b"c"]
    root = merkle.merkle_root(entries)
    assert not merkle.verify_consistency(5, 3, root, root, [])
