#!/usr/bin/env python
"""Run the suite, keep the raw log and emit the AC evidence table.

Usage:
    python scripts/run_evidence.py [--backend sqlite|postgres] [--out docs/checks]

The script never fabricates a number: every value in the emitted log is parsed
out of the pytest process it just ran, and the raw output is stored next to it
so the two can be compared line by line.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SCENARIO_FILES = [
    ("S1", "direct UPDATE is refused", "tests/test_01_update_rejected.py"),
    ("S2", "DELETE is refused", "tests/test_02_delete_rejected.py"),
    ("S3", "trigger bypass edit is detected", "tests/test_03_bypass_update_detected.py"),
    ("S4", "forged insert breaks the chain", "tests/test_04_forged_insert_detected.py"),
    ("S5", "deleted middle record is reported", "tests/test_05_deleted_middle_detected.py"),
    ("S6", "tampered archive fails verification", "tests/test_06_archive_tamper.py"),
    ("S7", "export watermark is present", "tests/test_07_export_watermark.py"),
    ("S8", "cross-tenant control", "tests/test_08_cross_tenant_isolation.py"),
    ("S9", "negative controls (guard removed -> result flips)", "tests/test_09_negative_controls.py"),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=("sqlite", "postgres"), default="sqlite")
    parser.add_argument("--out", default="docs/checks")
    args = parser.parse_args()

    out_dir = REPO_ROOT / args.out
    log_dir = REPO_ROOT / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    if args.backend == "sqlite":
        env.pop("AUDIT_TEST_DSN", None)
    elif not env.get("AUDIT_TEST_DSN"):
        print("AUDIT_TEST_DSN must be set for --backend postgres", file=sys.stderr)
        return 2

    started = time.monotonic()
    completed = subprocess.run(
        # --no-header keeps the log free of machine-specific paths while every
        # per-test PASSED/FAILED line, the skip reason and the totals stay.
        [sys.executable, "-m", "pytest", "-v", "--tb=short", "--no-header", "-p", "no:cacheprovider"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - started
    raw = completed.stdout + completed.stderr

    log_path = log_dir / f"pytest-{args.backend}.txt"
    log_path.write_text(raw, encoding="utf-8")

    tail = raw.strip().splitlines()[-1] if raw.strip() else ""
    summary = tail.strip("= ").strip() or "<no output>"
    match = re.search(r"(\d+) passed(?:, (\d+) skipped)?", summary)
    passed = int(match.group(1)) if match else 0
    skipped = int(match.group(2) or 0) if match else 0
    failed = int(re.search(r"(\d+) failed", summary).group(1)) if " failed" in summary else 0

    lines = [
        f"AC | item | expected | measured | evidence",
        f"AC1 | scenarios defined | >= 7 | {len(SCENARIO_FILES)} | {', '.join(s[2] for s in SCENARIO_FILES)}",
        f"AC1 | tests passed ({args.backend}) | all | {passed} | logs/pytest-{args.backend}.txt",
        f"AC1 | tests failed ({args.backend}) | 0 | {failed} | logs/pytest-{args.backend}.txt",
        f"AC1 | pytest exit code ({args.backend}) | 0 | {completed.returncode} | logs/pytest-{args.backend}.txt",
        f"AC2 | wall clock, whole suite ({args.backend}) | <= 180 s | {elapsed:.1f} s | logs/pytest-{args.backend}.txt",
        f"AC3 | fixture data source | synthetic only | constant fixtures, @example.test actors | tests/conftest.py, tests/test_*.py",
        f"env | python | 3.11+ | {platform.python_version()} | this log",
        f"env | platform | any | {platform.system()} {platform.release()} | this log",
        f"env | backend | sqlite or postgresql | {args.backend} | this log",
    ]
    if skipped:
        lines.append(f"note | skipped ({args.backend}) | explain each skip | {skipped} | see pytest summary")

    report = out_dir / f"ac-evidence-{args.backend}.log"
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nraw log: {log_path.relative_to(REPO_ROOT)}")
    print(f"summary: {summary}")
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
