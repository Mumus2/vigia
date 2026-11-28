# VIGIA hardening

The defensive half: stop the misconfiguration that lets the attacks work, and
rotate OSPF authentication keys safely.

## Config auditor

Checks an FRR OSPF config against VIGIA's baseline:

- every **access** interface is `passive-interface` (no OSPF to users);
- authentication is **RFC 5709 HMAC-SHA-256** via a key chain — not cleartext
  (RFC 2328 simple), not MD5;
- no cleartext `ip ospf authentication-key` anywhere.

```sh
python -m vigia_hardening audit ../lab/configs/r5/frr.conf --access eth2 --strict
python -m vigia_hardening audit samples/r5-hardened.conf      # -> OK
```

Interface role is inferred from prefix length (`/30`–`/32` = transit/loopback,
shorter = access), overridable with `--access`. Port-security is a switch-side
control (configure it on the access switch); it is out of scope for an FRR
config audit and called out rather than silently assumed.

## HKDF key rotation

Derives an independent key per link from one master with HKDF-SHA256
(RFC 5869), `info = link_id || epoch`, and emits an FRR key chain with
**overlapping** accept windows for hitless rollover. Disclosing one link key
reveals neither the master nor other links' keys. Rationale:
[`../docs/adr/0003-hkdf-per-link-keys.md`](../docs/adr/0003-hkdf-per-link-keys.md).

```sh
# master.hex: a 32-byte master key in hex, kept in strong custody (HSM/offline)
python -m vigia_hardening rotate --link r4-r5 --iface eth1 \
    --master-file master.hex --period 86400 --overlap 3600 --out kc.conf
```

The HKDF implementation is checked against the RFC 5869 Appendix A test vectors.

## Develop

```sh
cd hardening
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
ruff check vigia_hardening tests && mypy vigia_hardening && pytest -q
```
