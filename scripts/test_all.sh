#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1/5] Central layer and six detectors"
python -m pytest -q --tb=short tests

echo "[2/5] Task 02 threat intelligence"
PYTHONPATH=Task02_Threat_Intelligence python -m pytest -q --tb=short Task02_Threat_Intelligence/tests

echo "[3/5] Task 03 cross-module correlation"
python -m pytest -q --tb=short Task03_Cross_Module_Threat_Correlation/tests

echo "[4/5] Task 01 prevention and enforcement"
(cd Task01_Prevention_Enforcement && python -m pytest -q --tb=short)

echo "[5/5] Task 04 verification and recovery"
(cd Task04_Enforcement_Verification_Recovery && python -m pytest -q --tb=short)

echo "All five ADIS test suites passed."
