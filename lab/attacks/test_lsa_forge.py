# SPDX-License-Identifier: Apache-2.0
import lsa_forge as F


def _fletcher_residual_ok(lsa: bytes) -> bool:
    c0 = c1 = 0
    for i in range(F.OFF_OPTIONS, len(lsa)):
        c0 = (c0 + lsa[i]) % 255
        c1 = (c1 + c0) % 255
    return c0 == 0 and c1 == 0


def _ospf_cksum_ok(pkt: bytes) -> bool:
    s = 0
    for i in range(0, len(pkt) - 1, 2):
        if F.H_OFF_AUTH <= i < F.H_OFF_AUTH + 8:
            continue
        s += (pkt[i] << 8) | pkt[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF


def test_build_lsa_has_valid_fletcher():
    lsa = F.build_lsa(1, 0x0A000001, 0x0A000001, F.INITIAL_SEQ, body=b"\xde\xad\xbe\xef")
    assert _fletcher_residual_ok(lsa)
    assert len(lsa) == F.LSA_HDR_LEN + 4


def test_disguise_same_checksum_different_body():
    real = F.build_lsa(1, 0x0A000001, 0x0A000001, 0x08000005, body=b"\x01\x02\x03\x04")
    fake = F.disguise(real, new_body=b"\x09\x09\x09\x09")
    # same identity + seq + stored checksum field
    assert real[F.OFF_CKSUM : F.OFF_CKSUM + 2] == fake[F.OFF_CKSUM : F.OFF_CKSUM + 2]
    assert real[F.OFF_SEQ : F.OFF_SEQ + 4] == fake[F.OFF_SEQ : F.OFF_SEQ + 4]
    # different body -> different digest (what the sensor keys on)
    assert real[F.LSA_HDR_LEN :] != fake[F.LSA_HDR_LEN :]
    assert F.body_digest(real) != F.body_digest(fake)


def test_maxage_and_maxseq():
    a = F.build_lsa(1, 1, 1, F.INITIAL_SEQ, age=F.MAX_AGE)
    assert (a[F.OFF_AGE] << 8 | a[F.OFF_AGE + 1]) == F.MAX_AGE
    s = F.build_lsa(1, 1, 1, F.MAX_SEQ)
    assert int.from_bytes(s[F.OFF_SEQ : F.OFF_SEQ + 4], "big") == F.MAX_SEQ


def test_ospf_lsu_checksum_valid():
    lsa = F.build_lsa(1, 0x0A000001, 0x0A000001, F.INITIAL_SEQ)
    pkt = F.build_ospf_lsu(0x0A013201, 0x00000001, [lsa])
    assert pkt[1] == F.TYPE_LSUPD
    assert (pkt[2] << 8 | pkt[3]) == len(pkt)
    assert _ospf_cksum_ok(pkt)
