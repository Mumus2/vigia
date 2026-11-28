# SPDX-License-Identifier: Apache-2.0
import pytest
from nacl.signing import SigningKey

from vigia_collector import merkle
from vigia_collector.storage import AppendOnlyError, open_sqlite


def test_append_chain_and_root():
    store = open_sqlite()
    payloads = [f"entry-{i}".encode() for i in range(6)]
    for p in payloads:
        store.append("obs", p)
    assert store.size() == 6
    assert store.verify_chain()
    assert store.root() == merkle.merkle_root(payloads)


def test_inclusion_and_consistency_from_store():
    store = open_sqlite()
    payloads = [f"e{i}".encode() for i in range(7)]
    for p in payloads:
        store.append("obs", p)
    root = store.root()
    for i, p in enumerate(payloads):
        proof = store.inclusion_proof(i)
        assert merkle.verify_inclusion(merkle.hash_leaf(p), i, 7, proof, root)

    old_root = merkle.merkle_root(payloads[:3])
    cproof = store.consistency_proof(3)
    assert merkle.verify_consistency(3, 7, old_root, root, cproof)


def test_signed_tree_head():
    store = open_sqlite()
    for i in range(4):
        store.append("obs", f"x{i}".encode())
    sk = SigningKey.generate()
    sth = store.sign_root(sk)
    assert store.verify_sth(sk.verify_key, sth)
    # Tampered signature must fail.
    import dataclasses

    bad = dataclasses.replace(sth, sig=bytes([sth.sig[0] ^ 0xFF]) + sth.sig[1:])
    assert not store.verify_sth(sk.verify_key, bad)


def test_tamper_breaks_chain():
    store = open_sqlite()
    for i in range(3):
        store.append("obs", f"x{i}".encode())
    # Simulate an attacker editing a payload directly in the DB.
    store._conn.execute("UPDATE log_entries SET payload = ? WHERE seqno = 1", (b"evil",))
    store._conn.commit()
    with pytest.raises(AppendOnlyError):
        store.verify_chain()
