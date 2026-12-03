# Audit log integrity suite

An append-only audit log with a hash chain, plus the pytest suite that proves
tampering is either **refused** (by the table) or **detected** (by the
verifier, the sealed archive, or the export manifest).

Everything here is synthetic: fixture actors are `*@example.test`, resource ids
are `member-0000..0004`, and no real person, company or customer appears
anywhere in the code, the logs or the docs.

## What is under test

| Layer | File | Guarantee |
| --- | --- | --- |
| Table guards | `audit/schema.py` | `UPDATE`, `DELETE`, `TRUNCATE` abort; an append must continue the tenant chain |
| Chain | `audit/chain.py` | each record commits to the digest of its predecessor (`sha256(prev_hash + canonical_json(record))`) |
| Writer | `audit/writer.py` | the only sanctioned append path; never issues UPDATE/DELETE |
| Verifier | `audit/verify.py` | re-derives every digest, reports `sequence_gap`, `prev_hash_mismatch`, `record_hash_mismatch`, `empty_chain` |
| Archive | `audit/archive.py` | sealed JSONL segments with per-segment manifests and a digest link between them |
| Export | `audit/export.py` | watermarked CSV plus a detached manifest carrying the body digest |

The schema follows the platform convention: `id` (UUID), `org_id`, `site_id`,
`created_at`, `created_by`, `updated_at`, `deleted_at` (soft delete).
`updated_at` / `deleted_at` exist but the guard trigger makes them
unreachable, which is the point: the shared soft-delete column must not be
usable to hide audit evidence.

## Requirements

* Python 3.11 or newer
* `pip install -r requirements-dev.txt`
  (`SQLAlchemy 2.0`, `psycopg 3`, `pytest`, `pytest-timeout`)
* A database is optional. Without one the suite runs on SQLite; with
  `AUDIT_TEST_DSN` pointing at PostgreSQL 16 the same suite runs there.

## Run it

```bash
pip install -r requirements-dev.txt
python -m pytest -q            # SQLite, ~2 s
```

PostgreSQL 16 (the deployment target):

```bash
export AUDIT_TEST_DSN="postgresql+psycopg://${PGUSER}:${PGPASSWORD}@${PGHOST}:${PGPORT}/${PGDATABASE}"
python -m pytest -q            # PostgreSQL, ~90 s
```

Each test creates its own schema (PostgreSQL) or its own file (SQLite) and
drops it afterwards, so the suite is safe to run in parallel and does not
leave anything behind.

Expected tail of a healthy run:

```
35 passed, 1 skipped in 1.50s            # SQLite
36 passed in 74.59s                      # PostgreSQL 16 (76.5 s wall clock)
```

The single skip on SQLite is `test_truncate_is_refused`: `TRUNCATE` is a
PostgreSQL-only verb, so the case is declared skipped rather than pretended to
have run.

## Scenario map

| # | Scenario | Test file | Trigger | Expected |
| --- | --- | --- | --- | --- |
| S1 | direct UPDATE is refused | `tests/test_01_update_rejected.py` | `UPDATE audit_log SET payload=...` | error mentioning `append-only`; chain still verifies |
| S2 | DELETE is refused | `tests/test_02_delete_rejected.py` | `DELETE FROM audit_log WHERE id=...` | error mentioning `append-only`; five records remain |
| S3 | bypassing the trigger is detected | `tests/test_03_bypass_update_detected.py` | guards disabled, one row rewritten | `record_hash_mismatch` at exactly that `chain_seq` |
| S4 | forged insert breaks the chain | `tests/test_04_forged_insert_detected.py` | append with wrong `prev_hash` / skipped seq | refused live; `prev_hash_mismatch` when inserted with guards off |
| S5 | deleting a middle record is reported | `tests/test_05_deleted_middle_detected.py` | middle row removed with guards off | `prev_hash_mismatch` at the first record after the hole |
| S6 | tampered archive fails verification | `tests/test_06_archive_tamper.py` | one byte / one segment changed | `segment_digest_mismatch`, `segment_missing`, `segment_link_mismatch` |
| S7 | export watermark exists | `tests/test_07_export_watermark.py` | export, then strip or edit it | watermark on every record line; digest compared to the manifest |
| S8 | cross-tenant control | `tests/test_08_cross_tenant_isolation.py` | two tenants, one tampered | only the touched tenant reports findings |
| S9 | negative controls | `tests/test_09_negative_controls.py` | guard removed / chain re-hashed | the rejection disappears, and the sealed anchor disagrees |

S9 exists because a suite that only asserts "an error was raised" can pass for
the wrong reason. `test_control_update_succeeds_once_the_guard_is_removed`
shows the identical statement succeeding once the trigger is out of the way,
so the red result is attributable to the guard.

## Evidence

| Path | Content |
| --- | --- |
| `logs/pytest-sqlite.txt` | raw `pytest -q` output, SQLite backend |
| `logs/pytest-postgres.txt` | raw `pytest -q` output, PostgreSQL 16 backend |
| `docs/checks/ac-evidence-sqlite.log` | AC1/AC2/AC3 rows parsed from the run above |
| `docs/checks/ac-evidence-postgres.log` | same, PostgreSQL backend |

Regenerate both with:

```bash
python scripts/run_evidence.py --backend sqlite
AUDIT_TEST_DSN=... python scripts/run_evidence.py --backend postgres
```

The script runs pytest itself, writes the raw log, and parses pass/skip/fail
counts and wall-clock time out of that process - no number in the evidence
file is typed by hand.

## Continuous integration

`.github/workflows/ci.yml` has two jobs:

* `pytest (sqlite)` on Python 3.11 and 3.12, budget `timeout-minutes: 5`;
* `pytest (postgresql 16)` against a `postgres:16` service container,
  budget `timeout-minutes: 10`.

Both jobs run well inside the 3-minute acceptance budget: the SQLite job is a
few seconds of tests on top of the pip install, and the PostgreSQL job adds
container start-up to an ~80 s suite. Locally the whole PostgreSQL run measured
76.5 s wall clock by `scripts/run_evidence.py` (74.59 s reported by pytest for
the tests alone).

Local equivalent, no GitHub needed:

```bash
pip install -r requirements-dev.txt
python scripts/run_evidence.py --backend sqlite
```

## Interface points / mocks

This module has no dependency on other work orders. Where it needs something
that another module owns, it is explicit:

* **Actor identity** is passed in as a string (`actor=...`, `created_by=...`).
  The auth module is expected to supply the real principal; the tests supply
  synthetic `@example.test` values.
* **Archive storage** is a directory (`write_archive(path, ...)`). Point it at
  object storage when the real ingestion job lands; the verifier only needs to
  be able to `read_bytes()` each segment and its sidecar manifest.
* **Export delivery** returns bytes plus a manifest (`ExportArtifact`). The
  download endpoint is expected to ship both; the manifest is what a receiving
  party checks.
* **Clock** is injectable (`created_at`, `sealed_at`, `exported_at`) so tests
  are deterministic and no test depends on the wall clock.

## Known limitation, stated rather than hidden

`tests/test_05_deleted_middle_detected.py::test_truncating_the_tail_is_reported_as_a_short_chain`
pins a real property of hash chains: deleting the **newest** records leaves a
shorter chain that still verifies. A chain cannot detect its own truncation.
That is why the archive manifest and the export manifest carry `record_count`
and `body_sha256` - they are the anchors that make tail truncation visible.
`test_09_negative_controls.py::test_control_a_fully_rehashed_chain_passes_the_verifier`
makes the same point for a complete re-hash: with DDL rights an attacker can
recompute the whole chain, and only the pre-existing sealed anchor disagrees.

## Layout

```
audit/            canonical.py chain.py schema.py writer.py verify.py archive.py export.py
tests/            test_01 .. test_09, conftest.py
scripts/          run_evidence.py
logs/             raw pytest output
docs/checks/      AC evidence tables
.github/workflows/ci.yml
```
