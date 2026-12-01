"""Command-line verification runner for AccessForge.

Usage:  python run_security_tests.py

Runs (1) the hand-written security test suite from data/test_cases.json and
(2) the expected-vs-actual access matrix on the seed baseline, prints the
results and exits with status 1 if anything fails.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
import shutil

from core.data_store import DataStore
from core.verification import (
    build_verification,
    load_security_test_cases,
    mutant_engine_ignores_allowed_roles,
    run_security_tests,
    summarise,
)

ROOT = Path(__file__).resolve().parent


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    cases, errors = load_security_test_cases()
    for err in errors:
        print(f"[warn] {err}")
    results = run_security_tests(cases)
    print("=" * 110)
    print("SECURITY TEST SUITE (data/test_cases.json)")
    print("=" * 110)
    for r in results:
        row = r.to_dict()
        print(f"{row['Test ID']:<6} {row['Result']:<5} {row['Expected']:<6}→{row['Actual']:<6} "
              f"{row['Identity']:<26} {row['Action']:<6} {row['Scenario']}")
    suite_pass = sum(r.result == "PASS" for r in results)
    print(f"\n{suite_pass}/{len(results)} security tests passed")

    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(ROOT / "data" / "seed", Path(tmp) / "seed")
        users, objects = DataStore(tmp).load()
        summary = summarise(build_verification(users, objects))
    print(f"Expected vs Actual access matrix (seed baseline): {summary.passed}/{summary.total} PASS "
          f"({summary.percent}%)")

    mutant_fails = sum(r.result == "FAIL" for r in run_security_tests(cases, mutant_engine_ignores_allowed_roles))
    print(f"Mutation self-check: faulty engine produced {mutant_fails} FAIL(s) "
          f"({'detected' if mutant_fails else 'NOT detected'})")

    ok = suite_pass == len(results) and summary.failed == 0 and mutant_fails > 0 and not errors
    print("\nACCESS CONTROL ENGINE VERIFIED" if ok else "\nVERIFICATION FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
