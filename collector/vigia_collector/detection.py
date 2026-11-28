# SPDX-License-Identifier: Apache-2.0
"""Detection engine: correlate sensor observations against attestations.

An observed LSA is legitimate only if a *valid* attestation exists for its exact
identity tuple **and body digest**, signed by the key registered for that
router-id. Everything else becomes an alert. Because matching requires the body
digest, a disguised LSA (same seq+checksum, different body) cannot match the
real LSA's attestation and is flagged twice over.

Documented blind spot: an attacker who owns a router *and* its signing key can
mint a matching attestation for a forged LSA; see ``../docs/SPEC.md`` §8.
"""

from __future__ import annotations

from .attest import Attestation
from .models import Alert, Observation, SensorEvent

# Alert kinds
NEW_ROUTER_ID = "NEW_ROUTER_ID"
LSA_WITHOUT_ATTESTATION = "LSA_WITHOUT_ATTESTATION"
DISGUISED_LSA = "DISGUISED_LSA"
MAXAGE_FORGERY = "MAXAGE_FORGERY"
MAXSEQ_ANOMALY = "MAXSEQ_ANOMALY"
SEQ_ANOMALY = "SEQ_ANOMALY"
BAD_LS_CHECKSUM = "BAD_LS_CHECKSUM"
UNREGISTERED_KEY = "UNREGISTERED_KEY"


def _att_key(adv: str, lsa_type: int, lsid: str, seq: int, digest_hex: str) -> tuple:
    return (adv, lsa_type, lsid, seq, digest_hex.lower())


class Detector:
    """Stateful detector. Register router keys, feed attestations, then feed
    observations; each observation yields zero or more alerts."""

    def __init__(self) -> None:
        self._router_keys: dict[str, bytes] = {}
        self._valid_atts: set[tuple] = set()

    # --- registry & attestation intake ------------------------------------
    def register_router(self, router_id: str, pubkey: bytes) -> None:
        """Bind a router-id to its attestation public key (out-of-band trust)."""
        self._router_keys[router_id] = pubkey

    def add_attestation(self, att: Attestation) -> bool:
        """Accept an attestation only if it verifies under the *registered* key
        for its advertising router. Returns True if accepted."""
        registered = self._router_keys.get(att.adv)
        if registered is None:
            return False  # router-id has no registered key
        if att.pubkey != registered:
            return False  # key does not match the one we trust for this router
        if not att.verify():
            return False  # signature invalid
        self._valid_atts.add(
            _att_key(att.adv, att.lsa_type, att.lsid, att.seq, att.digest.hex())
        )
        return True

    # --- the hot path ------------------------------------------------------
    def process(self, obs: Observation) -> list[Alert]:
        alerts: list[Alert] = []

        def add(kind: str, severity: str, detail: str) -> None:
            alerts.append(
                Alert(
                    kind=kind,
                    severity=severity,
                    adv=obs.adv,
                    lsa_type=obs.lsa_type,
                    lsid=obs.lsid,
                    seq=obs.seq,
                    detail=detail,
                    observation_t=obs.t,
                )
            )

        attested = _att_key(
            obs.adv, obs.lsa_type, obs.lsid, obs.seq, obs.digest
        ) in self._valid_atts

        # 1. Origin validation.
        if obs.adv not in self._router_keys:
            add(
                NEW_ROUTER_ID,
                "critical",
                f"LSA from unregistered router-id {obs.adv} "
                f"(src {obs.src}); no trust anchor, cannot be attested",
            )
        elif not attested:
            add(
                LSA_WITHOUT_ATTESTATION,
                "critical",
                "no valid attestation matches this LSA's "
                "(type, link-state-id, seq, body digest)",
            )

        # 2. Semantic anomalies reported by the sensor.
        ev = obs.events
        if ev & SensorEvent.DISGUISED:
            add(
                DISGUISED_LSA,
                "critical",
                "two LSAs share sequence+checksum but differ in body "
                "(disguised-LSA signature)",
            )
        if ev & SensorEvent.MAXAGE:
            add(
                MAXAGE_FORGERY,
                "critical" if not attested else "warning",
                "LSA at MaxAge (premature flush?)",
            )
        if ev & SensorEvent.MAXSEQ:
            add(MAXSEQ_ANOMALY, "warning", "LSA at MaxSeq")
        if ev & (SensorEvent.SEQ_JUMP | SensorEvent.SEQ_REGRESS):
            which = "jump" if ev & SensorEvent.SEQ_JUMP else "regression"
            add(SEQ_ANOMALY, "warning", f"sequence-number {which}")

        # 3. Wire-level integrity.
        if not obs.cksum_ok:
            add(
                BAD_LS_CHECKSUM,
                "warning",
                "LS checksum does not validate (corrupt or crafted)",
            )

        return alerts
