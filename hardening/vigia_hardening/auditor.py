# SPDX-License-Identifier: Apache-2.0
"""Audit an FRR OSPF configuration for the hardening baseline VIGIA assumes.

Checks, per the defensive half of the project:

* every **access** interface (broadcast segment facing users) is
  ``passive-interface`` — no OSPF should ever be spoken to users;
* authentication is **RFC 5709 HMAC-SHA-256** via a key chain, not cleartext
  (RFC 2328 simple) and not MD5;
* no cleartext ``ip ospf authentication-key`` is present anywhere.

Interface role is inferred from prefix length (``/30``–``/32`` = transit or
loopback, shorter = access/broadcast), overridable by the caller. Port-security
is a switch-side control and out of scope here; see ``../README.md``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Interface:
    name: str
    addresses: list[tuple[str, int]] = field(default_factory=list)
    passive: bool = False  # from `ip ospf passive`
    auth_keychain: str | None = None
    auth_message_digest: bool = False  # MD5
    auth_simple: bool = False  # cleartext `ip ospf authentication`
    auth_key_plain: bool = False  # `ip ospf authentication-key ...`


@dataclass
class OspfConfig:
    passive_default: bool = False
    passive_interfaces: set[str] = field(default_factory=set)
    no_passive_interfaces: set[str] = field(default_factory=set)


@dataclass
class KeyChain:
    name: str
    algorithms: set[str] = field(default_factory=set)


@dataclass
class FrrModel:
    interfaces: dict[str, Interface]
    ospf: OspfConfig
    key_chains: dict[str, KeyChain]


@dataclass(frozen=True)
class Finding:
    severity: str  # "critical" | "warning" | "info"
    where: str
    issue: str
    recommendation: str


_ADDR_RE = re.compile(r"ip address (\d+\.\d+\.\d+\.\d+)/(\d+)")


def parse_frr_config(text: str) -> FrrModel:
    interfaces: dict[str, Interface] = {}
    ospf = OspfConfig()
    key_chains: dict[str, KeyChain] = {}
    ctx: tuple[str, str] | None = None  # ("iface"|"ospf"|"keychain", name)

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "!":
            ctx = None
            continue

        if line.startswith("interface "):
            name = line.split(None, 1)[1].strip()
            interfaces.setdefault(name, Interface(name))
            ctx = ("iface", name)
            continue
        if line.startswith("router ospf"):
            ctx = ("ospf", "")
            continue
        if line.startswith("key chain "):
            name = line.split(None, 2)[2].strip()
            key_chains.setdefault(name, KeyChain(name))
            ctx = ("keychain", name)
            continue

        if ctx and ctx[0] == "iface":
            iface = interfaces[ctx[1]]
            m = _ADDR_RE.search(line)
            if m:
                iface.addresses.append((m.group(1), int(m.group(2))))
            elif line == "ip ospf passive":
                iface.passive = True
            elif line.startswith("ip ospf authentication key-chain"):
                iface.auth_keychain = line.split()[-1]
            elif line.startswith("ip ospf authentication message-digest"):
                iface.auth_message_digest = True
            elif line.startswith("ip ospf authentication-key"):
                iface.auth_key_plain = True
            elif line == "ip ospf authentication":
                iface.auth_simple = True
        elif ctx and ctx[0] == "ospf":
            if line == "passive-interface default":
                ospf.passive_default = True
            elif line.startswith("no passive-interface"):
                ospf.no_passive_interfaces.add(line.split()[-1])
            elif line.startswith("passive-interface"):
                ospf.passive_interfaces.add(line.split()[-1])
        elif (
            ctx
            and ctx[0] == "keychain"
            and line.startswith("cryptographic-algorithm")
        ):
            key_chains[ctx[1]].algorithms.add(line.split()[-1])

    return FrrModel(interfaces, ospf, key_chains)


def _is_passive(model: FrrModel, name: str) -> bool:
    if name in model.ospf.no_passive_interfaces:
        return False
    if model.ospf.passive_default:
        return True
    return name in model.ospf.passive_interfaces or model.interfaces[name].passive


def _role(plen: int) -> str:
    if plen == 32:
        return "loopback"
    if plen >= 30:
        return "transit"
    return "access"


def audit(model: FrrModel, access_override: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []

    for name, iface in model.interfaces.items():
        if not iface.addresses:
            continue
        min_plen = min(p for _, p in iface.addresses)
        if access_override and name in access_override:
            role = "access"
        else:
            role = _role(min_plen)

        # Cleartext key anywhere is critical.
        if iface.auth_key_plain or iface.auth_simple:
            findings.append(
                Finding(
                    "critical", name,
                    "cleartext OSPF authentication (RFC 2328 simple password)",
                    "replace with an RFC 5709 HMAC-SHA-256 key chain",
                )
            )

        if role == "access" and not _is_passive(model, name):
            findings.append(
                Finding(
                    "critical", name,
                    "access interface is not passive; OSPF is spoken to users",
                    f"add `passive-interface {name}` (or `ip ospf passive`)",
                )
            )
        elif role == "transit":
            kc = iface.auth_keychain
            if kc is None and not iface.auth_message_digest:
                findings.append(
                    Finding(
                        "warning", name,
                        "transit interface has no OSPF authentication",
                        "configure an HMAC-SHA-256 key chain on this link",
                    )
                )
            elif iface.auth_message_digest and kc is None:
                findings.append(
                    Finding(
                        "warning", name,
                        "OSPF authentication uses MD5 (RFC 2328)",
                        "migrate to RFC 5709 HMAC-SHA-256 via a key chain",
                    )
                )
            elif kc is not None:
                algos = model.key_chains.get(kc, KeyChain(kc)).algorithms
                if "hmac-sha-256" not in algos:
                    findings.append(
                        Finding(
                            "warning", name,
                            f"key chain {kc} is not hmac-sha-256 ({algos or 'unset'})",
                            "set `cryptographic-algorithm hmac-sha-256` in the key chain",
                        )
                    )

    return findings
