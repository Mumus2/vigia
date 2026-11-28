# SPDX-License-Identifier: Apache-2.0
from nacl.signing import SigningKey

from vigia_collector.attest import Attestation, body_digest, build_message, ip_to_u32


def test_ip_to_u32():
    assert ip_to_u32("10.0.0.1") == 0x0A000001
    assert ip_to_u32("255.255.255.255") == 0xFFFFFFFF
    assert ip_to_u32("0.0.0.0") == 0


def test_message_is_58_bytes_and_domain_separated():
    msg = build_message(0x0A000001, 1, 0x0A000001, -2147483646, b"\x00" * 32)
    assert len(msg) == 58
    assert msg.startswith(b"VIGIA-ATT-v1\x00")


def test_body_digest_skips_age():
    lsa = bytes(range(40))
    import hashlib

    assert body_digest(lsa) == hashlib.sha256(lsa[2:]).digest()


def _make(sk, adv, lsa_type, lsid, seq, digest):
    msg = build_message(ip_to_u32(adv), lsa_type, ip_to_u32(lsid), seq, digest)
    sig = sk.sign(msg).signature
    return Attestation(adv, lsa_type, lsid, seq, digest, bytes(sk.verify_key), sig)


def test_valid_signature_verifies():
    sk = SigningKey.generate()
    att = _make(sk, "10.0.0.1", 1, "10.0.0.1", 5, b"\x11" * 32)
    assert att.verify()


def test_tampered_fields_fail():
    sk = SigningKey.generate()
    att = _make(sk, "10.0.0.1", 1, "10.0.0.1", 5, b"\x11" * 32)
    assert not Attestation(
        att.adv, att.lsa_type, att.lsid, att.seq + 1, att.digest, att.pubkey, att.sig
    ).verify()
    assert not Attestation(
        att.adv, att.lsa_type, att.lsid, att.seq, b"\x22" * 32, att.pubkey, att.sig
    ).verify()


def test_from_json_roundtrip():
    sk = SigningKey.generate()
    att = _make(sk, "10.0.0.2", 2, "10.0.0.9", -7, b"\xab" * 32)
    obj = {
        "v": 1,
        "adv": att.adv,
        "lsa_type": att.lsa_type,
        "lsid": att.lsid,
        "seq": att.seq,
        "digest": att.digest.hex(),
        "pubkey": att.pubkey.hex(),
        "sig": att.sig.hex(),
    }
    assert Attestation.from_json(obj).verify()
