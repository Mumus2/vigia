# SPDX-License-Identifier: Apache-2.0
"""Core data types shared across the collector."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import IntFlag


class SensorEvent(IntFlag):
    """Mirror of ``lsdb_event_flags`` in ``sensor/include/lsdb.h``."""

    NEW_IDENTITY = 1 << 0
    NEW_ROUTER = 1 << 1
    SEQ_JUMP = 1 << 2
    SEQ_REGRESS = 1 << 3
    MAXAGE = 1 << 4
    MAXSEQ = 1 << 5
    DISGUISED = 1 << 6


@dataclass(frozen=True)
class Observation:
    """One LSA observed by the sensor (parsed from its NDJSON output)."""

    t: int
    src: str
    area: str
    lsa_type: int
    lsid: str
    adv: str
    seq: int
    age: int
    cksum: int
    cksum_ok: bool
    digest: str  # hex
    events: SensorEvent

    @staticmethod
    def from_json(obj: dict) -> Observation:
        return Observation(
            t=int(obj["t"]),
            src=str(obj["src"]),
            area=str(obj.get("area", "0.0.0.0")),
            lsa_type=int(obj["lsa_type"]),
            lsid=str(obj["lsid"]),
            adv=str(obj["adv"]),
            seq=int(obj["seq"]),
            age=int(obj["age"]),
            cksum=int(obj["cksum"]),
            cksum_ok=bool(obj["cksum_ok"]),
            digest=str(obj["digest"]),
            events=SensorEvent(int(obj.get("events", 0))),
        )


@dataclass(frozen=True)
class Alert:
    """A detection finding about one observation."""

    kind: str
    severity: str  # "info" | "warning" | "critical"
    adv: str
    lsa_type: int
    lsid: str
    seq: int
    detail: str
    observation_t: int

    def to_json(self) -> str:
        return json.dumps(
            {
                "kind": self.kind,
                "severity": self.severity,
                "adv": self.adv,
                "lsa_type": self.lsa_type,
                "lsid": self.lsid,
                "seq": self.seq,
                "detail": self.detail,
                "observation_t": self.observation_t,
            },
            sort_keys=True,
        )


@dataclass
class LogEntry:
    """One append-only log entry."""

    seqno: int
    kind: str  # "obs" | "att" | "alert"
    payload: bytes  # canonical bytes committed to the Merkle tree
    prev_hash: bytes
    entry_hash: bytes
    extras: dict = field(default_factory=dict)
