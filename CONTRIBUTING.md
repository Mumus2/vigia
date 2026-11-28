# Contributing to VIGIA

Thanks for your interest. VIGIA is research-grade defensive tooling; the most
valuable contributions are **reproducing the detection matrix** in your own lab
and reporting where it holds or breaks.

## Ground rules

- The offensive tooling in `lab/attacks/` is for **isolated, authorised lab use
  only**. Do not file issues containing attacks run against networks you do not
  own or have explicit permission to test.
- Keep the honesty bar: if a change weakens detection or widens a blind spot,
  say so in the PR and update [`docs/DETECTION-MATRIX.md`](docs/DETECTION-MATRIX.md)
  and [`docs/SPEC.md`](docs/SPEC.md) §8.

## Before you open a PR

Everything below must pass; CI runs the same.

```sh
# sensor (C)
cd sensor && make test && make fuzz        # fuzzing needs clang

# attestation (C) — needs libsodium-dev
cd attestation && make test

# collector (Python)
cd collector && pip install -e '.[dev]' && ruff check vigia_collector tests \
    && mypy vigia_collector && pytest -q

# hardening (Python)
cd hardening && pip install -e '.[dev]' && ruff check vigia_hardening tests \
    && mypy vigia_hardening && pytest -q

# attack-forging (pure)
cd lab/attacks && python -m pytest -q test_lsa_forge.py
```

## Style

- C: C11, `-Wall -Wextra -Wpedantic`; the parser path stays bounds-checked and
  allocation-free. New untrusted-input code needs a fuzz target.
- Python: ruff + mypy clean, line length 90.
- Commits: imperative subject, explain the *why*. One logical change per PR.

## Security issues

Please report suspected vulnerabilities privately to the maintainer rather than
in a public issue, with a class-of-problem description (not a working exploit).
