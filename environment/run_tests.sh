#!/usr/bin/env bash
# Run the SAFEVM baseline tests, security tests and PoCs.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/safevm" || exit 2
echo "== baseline =="
python -m pytest tests/test_baseline.py -q
echo "== security =="
python -m pytest tests/test_security.py -q
echo "== poc =="
python tools/run_poc.py

