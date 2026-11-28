# SPDX-License-Identifier: Apache-2.0
from nacl.signing import SigningKey

from vigia_collector import detection
from vigia_collector.attest import Attestation, build_message, ip_to_u32
from vigia_collector.detection import Detector
from vigia_collector.models import Observation, SensorEvent


def make_attestation(sk, adv, lsa_type, lsid, seq, digest):
    msg = build_message(ip_to_u32(adv), lsa_type, ip_to_u32(lsid), seq, digest)
    sig = sk.sign(msg).signature
    return Attestation(adv, lsa_type, lsid, seq, digest, bytes(sk.verify_key), sig)


def make_obs(adv, lsa_type, lsid, seq, digest, *, events=0, cksum_ok=True, age=20):
    return Observation(
        t=1, src="10.0.0.1", area="0.0.0.0", lsa_type=lsa_type, lsid=lsid,
        adv=adv, seq=seq, age=age, cksum=1234, cksum_ok=cksum_ok,
        digest=digest.hex(), events=SensorEvent(events),
    )


def test_attested_lsa_has_no_origin_alert():
    sk = SigningKey.generate()
    digest = b"\x10" * 32
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    assert d.add_attestation(make_attestation(sk, "10.0.0.1", 1, "10.0.0.1", 5, digest))
    alerts = d.process(make_obs("10.0.0.1", 1, "10.0.0.1", 5, digest))
    assert alerts == []


def test_unregistered_router():
    d = Detector()
    alerts = d.process(make_obs("192.0.2.66", 1, "192.0.2.66", 5, b"\x00" * 32))
    kinds = {a.kind for a in alerts}
    assert detection.NEW_ROUTER_ID in kinds
    new_router = [a for a in alerts if a.kind == detection.NEW_ROUTER_ID]
    assert all(a.severity == "critical" for a in new_router)


def test_lsa_without_attestation():
    sk = SigningKey.generate()
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    # Registered router, but no attestation for this instance.
    alerts = d.process(make_obs("10.0.0.1", 1, "10.0.0.1", 9, b"\x00" * 32))
    assert detection.LSA_WITHOUT_ATTESTATION in {a.kind for a in alerts}


def test_disguised_lsa_flagged_twice():
    sk = SigningKey.generate()
    real_digest = b"\x10" * 32
    forged_digest = b"\x99" * 32
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    d.add_attestation(make_attestation(sk, "10.0.0.1", 1, "10.0.0.1", 5, real_digest))
    # Forged body + sensor's disguised event.
    alerts = d.process(
        make_obs("10.0.0.1", 1, "10.0.0.1", 5, forged_digest,
                 events=SensorEvent.DISGUISED)
    )
    kinds = {a.kind for a in alerts}
    assert detection.DISGUISED_LSA in kinds
    assert detection.LSA_WITHOUT_ATTESTATION in kinds


def test_maxage_without_attestation_is_critical():
    sk = SigningKey.generate()
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    alerts = d.process(
        make_obs("10.0.0.1", 2, "10.0.0.2", 7, b"\x00" * 32,
                 events=SensorEvent.MAXAGE)
    )
    maxage = [a for a in alerts if a.kind == detection.MAXAGE_FORGERY]
    assert maxage and maxage[0].severity == "critical"


def test_bad_checksum_alert():
    sk = SigningKey.generate()
    digest = b"\x10" * 32
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    d.add_attestation(make_attestation(sk, "10.0.0.1", 1, "10.0.0.1", 5, digest))
    alerts = d.process(make_obs("10.0.0.1", 1, "10.0.0.1", 5, digest, cksum_ok=False))
    assert detection.BAD_LS_CHECKSUM in {a.kind for a in alerts}


def test_attestation_with_wrong_key_rejected():
    sk = SigningKey.generate()
    other = SigningKey.generate()
    d = Detector()
    d.register_router("10.0.0.1", bytes(sk.verify_key))
    # Attestation signed by a different key than the registered one.
    att = make_attestation(other, "10.0.0.1", 1, "10.0.0.1", 5, b"\x10" * 32)
    assert not d.add_attestation(att)
