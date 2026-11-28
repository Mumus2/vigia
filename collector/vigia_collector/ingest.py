# SPDX-License-Identifier: Apache-2.0
"""Glue: stream sensor observations and attestations through the detector and
into the append-only log."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator

from .attest import Attestation
from .detection import Detector
from .models import Alert, Observation
from .storage import LogStore


def load_attestations(
    lines: Iterable[str], detector: Detector, store: LogStore | None = None
) -> tuple[int, int]:
    """Feed attestation NDJSON lines to the detector (and optionally the log).

    Returns (accepted, rejected)."""
    accepted = rejected = 0
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        att = Attestation.from_json(json.loads(raw))
        if detector.add_attestation(att):
            accepted += 1
            if store is not None:
                store.append("att", raw.encode())
        else:
            rejected += 1
    return accepted, rejected


def ingest_observations(
    lines: Iterable[str], detector: Detector, store: LogStore | None = None
) -> Iterator[Alert]:
    """Process observation NDJSON lines, logging each observation and alert and
    yielding every alert raised."""
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        obs = Observation.from_json(json.loads(raw))
        if store is not None:
            store.append("obs", raw.encode())
        for alert in detector.process(obs):
            if store is not None:
                store.append("alert", alert.to_json().encode())
            yield alert
