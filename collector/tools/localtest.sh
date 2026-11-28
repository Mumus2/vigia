#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -d .venv ]; then
    python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -e '.[dev]'
echo "=== ruff ==="
ruff check vigia_collector tests
echo "=== mypy ==="
mypy vigia_collector || true
echo "=== pytest ==="
pytest -q
