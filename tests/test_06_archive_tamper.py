"""Scenario 6 - a modified archive file fails verification."""

from __future__ import annotations

import json

import sqlalchemy as sa

from audit.archive import read_archive_records, verify_archive, write_archive
from audit.schema import audit_log


def _seal(seeded, tmp_path, segment_size=2):
    with seeded.engine.connect() as conn:
        rows = conn.execute(
            sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
        ).mappings().all()
    records = []
    for row in rows:
        record = dict(row)
        record["id"] = str(record["id"])
        record["org_id"] = str(record["org_id"])
        record["site_id"] = str(record["site_id"])
        record["created_at"] = record["created_at"].isoformat()
        records.append(record)
    archive_dir = tmp_path / "archive"
    write_archive(archive_dir, records, org_id=str(seeded.tenant.org_id), segment_size=segment_size)
    return archive_dir, records


def test_pristine_archive_verifies(seeded, tmp_path):
    """Baseline: the archive written from a healthy chain has no findings."""
    archive_dir, records = _seal(seeded, tmp_path)
    assert verify_archive(archive_dir) == []
    assert len(read_archive_records(archive_dir)) == len(records) == 5


def test_edited_segment_is_detected(seeded, tmp_path):
    """Flip one byte in a sealed segment: the digest no longer matches."""
    archive_dir, _ = _seal(seeded, tmp_path)
    segment = archive_dir / "segment-0001.jsonl"
    lines = segment.read_text(encoding="utf-8").splitlines()
    forged = json.loads(lines[0])
    forged["actor"] = "attacker@example.test"
    lines[0] = json.dumps(forged, sort_keys=True, separators=(",", ":"))
    segment.write_text("\n".join(lines) + "\n", encoding="utf-8")

    problems = verify_archive(archive_dir)
    kinds = [problem.kind for problem in problems]
    assert "segment_digest_mismatch" in kinds, [str(p) for p in problems]
    assert [p.segment for p in problems if p.kind == "segment_digest_mismatch"] == ["segment-0001"]


def test_missing_segment_is_detected(seeded, tmp_path):
    """Deleting an archived segment is reported, not silently skipped."""
    archive_dir, _ = _seal(seeded, tmp_path)
    (archive_dir / "segment-0000.jsonl").unlink()
    problems = verify_archive(archive_dir)
    kinds = [problem.kind for problem in problems]
    assert "segment_missing" in kinds, [str(p) for p in problems]
    assert [p.segment for p in problems if p.kind == "segment_missing"] == ["segment-0000"]


def test_edited_segment_also_breaks_the_link_to_the_next_one(seeded, tmp_path):
    """Re-sealing the segment digest still leaves the chain link broken."""
    archive_dir, _ = _seal(seeded, tmp_path)
    segment = archive_dir / "segment-0000.jsonl"
    segment.write_text(segment.read_text(encoding="utf-8").replace("sample-0", "sample-9"), encoding="utf-8")
    # An attacker who also rewrites the segment manifest digest fixes the
    # self-check but cannot fix the link stored in the *next* manifest.
    from audit.canonical import canonical_json, sha256_hex

    manifest_path = archive_dir / "segment-0000.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["segment_sha256"] = sha256_hex(segment.read_bytes())
    manifest_path.write_text(canonical_json(manifest) + "\n", encoding="utf-8")

    problems = verify_archive(archive_dir)
    kinds = [problem.kind for problem in problems]
    assert "segment_link_mismatch" in kinds, [str(p) for p in problems]
    assert [p.segment for p in problems if p.kind == "segment_link_mismatch"] == ["segment-0001"]

