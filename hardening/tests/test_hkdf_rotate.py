# SPDX-License-Identifier: Apache-2.0
import datetime as dt

from vigia_hardening.hkdf_rotate import (
    derive_link_key,
    generate_keychain,
    hkdf,
)


def test_rfc5869_test_case_1():
    # RFC 5869 Appendix A.1 (SHA-256).
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf(ikm, salt, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_per_link_keys_independent_and_deterministic():
    master = b"\x11" * 32
    k_a1 = derive_link_key(master, "r4-r5", 1)
    k_a1_again = derive_link_key(master, "r4-r5", 1)
    k_a2 = derive_link_key(master, "r4-r5", 2)
    k_b1 = derive_link_key(master, "r3-r4", 1)
    assert k_a1 == k_a1_again  # deterministic
    assert k_a1 != k_a2  # epoch changes the key
    assert k_a1 != k_b1  # link changes the key
    assert len(k_a1) == 32


def test_keychain_has_overlapping_windows():
    master = b"\x22" * 32
    anchor = dt.datetime(2026, 1, 1)
    out = generate_keychain("r4-r5", master, [5, 6], 86400, 3600, anchor)
    assert "key chain KC-r4-r5" in out
    assert out.count("cryptographic-algorithm hmac-sha-256") == 2
    assert "send-lifetime" in out and "accept-lifetime" in out
    # Two distinct derived key strings.
    keys = [line.split()[-1] for line in out.splitlines() if "key-string" in line]
    assert len(keys) == 2 and keys[0] != keys[1]
