# SPDX-License-Identifier: Apache-2.0
"""Reproducible detection matrix.

Builds, for each published IGP attack class, the observation stream the sensor
would emit plus the attestations the collector would hold, runs them through the
:class:`~vigia_collector.detection.Detector`, and reports the verdict. This
makes the detection matrix reproducible in CI (no live lab needed) and keeps
``docs/DETECTION-MATRIX.md`` honest — including the case VIGIA does **not**
catch (a stolen router key).

Wall-clock latency and the live false-positive rate are properties of the
running lab; here "detected" means the detector raised the expected alert on the
first observation carrying the attack, and the false-positive scenario proves a
stream of purely legitimate, attested traffic raises nothing.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from nacl.signing import SigningKey

from .attest import Attestation, build_message, ip_to_u32
from .detection import (
    BAD_LS_CHECKSUM,
    DISGUISED_LSA,
    LSA_WITHOUT_ATTESTATION,
    MAXAGE_FORGERY,
    MAXSEQ_ANOMALY,
    NEW_ROUTER_ID,
    Detector,
)
from .models import Observation, SensorEvent

R5 = "10.255.0.5"


def _att(sk: SigningKey, adv: str, lsa_type: int, lsid: str, seq: int, digest: bytes):
    msg = build_message(ip_to_u32(adv), lsa_type, ip_to_u32(lsid), seq, digest)
    return Attestation(
        adv, lsa_type, lsid, seq, digest, bytes(sk.verify_key), sk.sign(msg).signature
    )


def _obs(adv, lsa_type, lsid, seq, digest, *, events=0, cksum_ok=True, age=20, t=1):
    return Observation(
        t=t, src="10.1.50.66", area="0.0.0.1", lsa_type=lsa_type, lsid=lsid,
        adv=adv, seq=seq, age=age, cksum=4242, cksum_ok=cksum_ok,
        digest=digest.hex(), events=SensorEvent(events),
    )


@dataclass
class ScenarioResult:
    name: str
    injector: str
    detected: bool
    alert_kinds: list[str] = field(default_factory=list)
    severity: str = ""
    note: str = ""


def _severity(alerts) -> str:
    order = {"critical": 3, "warning": 2, "info": 1, "": 0}
    worst = max((a.severity for a in alerts), key=lambda s: order[s], default="")
    return worst


def run_matrix() -> list[ScenarioResult]:
    results: list[ScenarioResult] = []

    # Trust anchor for the legitimate r5.
    r5_key = SigningKey.generate()
    real_digest = b"\x10" * 32

    # 0. Baseline: legitimate attested LSA -> nothing.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    d.add_attestation(_att(r5_key, R5, 1, R5, 5, real_digest))
    a = d.process(_obs(R5, 1, R5, 5, real_digest))
    results.append(
        ScenarioResult("legitimate attested LSA", "(baseline)", bool(a),
                       [x.kind for x in a], _severity(a),
                       "control: must raise nothing")
    )

    # 1. Unattested injection from a registered router-id.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    a = d.process(_obs(R5, 1, R5, 7, b"\x20" * 32, events=SensorEvent.SEQ_JUMP))
    results.append(
        ScenarioResult("unattested LSA injection", "unattested", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert LSA_WITHOUT_ATTESTATION in {x.kind for x in a}

    # 2. Phantom router-id.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    a = d.process(_obs("10.66.66.66", 1, "10.66.66.66", 5, b"\x30" * 32,
                       events=SensorEvent.NEW_ROUTER | SensorEvent.NEW_IDENTITY))
    results.append(
        ScenarioResult("phantom router-id", "new-router", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert NEW_ROUTER_ID in {x.kind for x in a}

    # 3. Premature MaxAge flush.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    a = d.process(_obs(R5, 1, R5, 8, b"\x40" * 32, events=SensorEvent.MAXAGE, age=3600))
    results.append(
        ScenarioResult("premature MaxAge flush", "maxage", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert MAXAGE_FORGERY in {x.kind for x in a}

    # 4. MaxSeq.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    a = d.process(_obs(R5, 1, R5, 0x7FFFFFFF, b"\x50" * 32, events=SensorEvent.MAXSEQ))
    results.append(
        ScenarioResult("MaxSeq", "maxseq", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert MAXSEQ_ANOMALY in {x.kind for x in a}

    # 5. Disguised LSA: real one attested, forged body reuses seq+checksum.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    d.add_attestation(_att(r5_key, R5, 1, R5, 5, real_digest))
    d.process(_obs(R5, 1, R5, 5, real_digest))  # the real one, no alert
    a = d.process(_obs(R5, 1, R5, 5, b"\x99" * 32, events=SensorEvent.DISGUISED))
    results.append(
        ScenarioResult("disguised LSA", "disguised", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert DISGUISED_LSA in {x.kind for x in a}
    assert LSA_WITHOUT_ATTESTATION in {x.kind for x in a}

    # 6. Corrupt / crafted LS checksum on the wire.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    d.add_attestation(_att(r5_key, R5, 1, R5, 5, real_digest))
    a = d.process(_obs(R5, 1, R5, 5, real_digest, cksum_ok=False))
    results.append(
        ScenarioResult("bad LS checksum", "(wire)", bool(a),
                       [x.kind for x in a], _severity(a), "")
    )
    assert BAD_LS_CHECKSUM in {x.kind for x in a}

    # 7. Stolen router key: attacker forges the LSA AND a matching attestation.
    #    VIGIA cannot tell this from the real router. Documented limit.
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    forged_digest = b"\x77" * 32
    d.add_attestation(_att(r5_key, R5, 1, R5, 9, forged_digest))  # minted w/ stolen key
    a = d.process(_obs(R5, 1, R5, 9, forged_digest))
    results.append(
        ScenarioResult("stolen router key", "(n/a)", bool(a),
                       [x.kind for x in a], _severity(a),
                       "NOT detected by design — see SPEC §8; mitigate with key custody")
    )
    assert a == []  # the gap is real and we assert it stays visible

    return results


def false_positive_count(n: int = 50) -> int:
    """Run n legitimate, attested observations; count spurious alerts."""
    r5_key = SigningKey.generate()
    d = Detector()
    d.register_router(R5, bytes(r5_key.verify_key))
    spurious = 0
    for i in range(n):
        # OSPF sequence space is signed; the initial seq 0x80000001 is -2^31+1.
        seq = -2147483647 + i
        digest = bytes([i % 256]) * 32
        d.add_attestation(_att(r5_key, R5, 1, R5, seq, digest))
        # normal refresh: +1 seq, no sensor events
        spurious += len(d.process(_obs(R5, 1, R5, seq, digest)))
    return spurious


def format_markdown(results: list[ScenarioResult]) -> str:
    rows = [
        "| Attack | Injector | Detected? | Alerts | Severity |",
        "|--------|----------|-----------|--------|----------|",
    ]
    for r in results:
        det = "✅ yes" if r.detected else "❌ **no**"
        kinds = ", ".join(sorted(set(r.alert_kinds))) or "—"
        rows.append(
            f"| {r.name} | `{r.injector}` | {det} | {kinds} | {r.severity or '—'} |"
        )
    return "\n".join(rows)
