# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

from vigia_hardening.auditor import audit, parse_frr_config

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _audit_file(name: str):
    return audit(parse_frr_config((SAMPLES / name).read_text()))


def test_insecure_flags_access_and_transit():
    findings = _audit_file("r5-insecure.conf")
    by_where = {(f.where, f.severity) for f in findings}
    # eth2 is a /24 access interface that is not passive -> critical
    assert ("eth2", "critical") in by_where
    # eth1 is a /30 transit interface with no authentication -> warning
    assert ("eth1", "warning") in by_where


def test_hardened_is_clean():
    assert _audit_file("r5-hardened.conf") == []


def test_cleartext_key_is_critical():
    cfg = """
interface eth1
 ip address 10.0.0.1/30
 ip ospf authentication-key SECRET
!
"""
    findings = audit(parse_frr_config(cfg))
    assert any(f.severity == "critical" for f in findings)


def test_md5_is_flagged():
    cfg = """
interface eth1
 ip address 10.0.0.1/30
 ip ospf authentication message-digest
!
"""
    findings = audit(parse_frr_config(cfg))
    assert any("MD5" in f.issue for f in findings)


def test_access_override():
    cfg = """
interface eth9
 ip address 192.0.2.1/30
!
"""
    # /30 would normally be transit, but override marks it access.
    findings = audit(parse_frr_config(cfg), access_override={"eth9"})
    assert any(f.where == "eth9" and "passive" in f.issue for f in findings)
