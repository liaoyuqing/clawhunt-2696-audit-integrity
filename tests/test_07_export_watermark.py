"""Scenario 7 - the export carries a watermark, and a stripped export is detected."""

from __future__ import annotations

import sqlalchemy as sa

from audit.export import export_chain, reattach_body, verify_export
from audit.schema import audit_log


def _rows(seeded):
    with seeded.engine.connect() as conn:
        rows = conn.execute(
            sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
        ).mappings().all()
    out = []
    for row in rows:
        record = dict(row)
        record["created_at"] = record["created_at"].isoformat()
        out.append(record)
    return out


def test_export_contains_the_watermark_on_every_line(seeded):
    """Header banner plus a trailing column, on every single data line."""
    artifact = export_chain(
        _rows(seeded),
        org_id=str(seeded.tenant.org_id),
        exported_by="auditor@example.test",
        watermark="WM-DEMO-0001",
    )
    text = artifact.body.decode("utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    assert lines[0].startswith("# audit export")
    assert "WM-DEMO-0001" in lines[0]
    # banner + CSV column header + five records
    assert len(lines) == 7, f"expected a banner, a column header and 5 records, got {len(lines)}"
    assert lines[1].split(",")[-1] == "watermark", lines[1]
    for index, line in enumerate(lines[2:], start=2):
        assert line.endswith(",WM-DEMO-0001"), f"watermark missing on line {index}: {line}"
    assert text.rstrip().splitlines()[-1].endswith("WM-DEMO-0001")
    assert verify_export(artifact) == []


def test_manifest_records_the_body_digest_and_record_count(seeded):
    """The detached manifest is what makes a later edit detectable."""
    artifact = export_chain(
        _rows(seeded),
        org_id=str(seeded.tenant.org_id),
        exported_by="auditor@example.test",
        watermark="WM-DEMO-0002",
    )
    assert artifact.manifest["record_count"] == 5
    assert artifact.manifest["body_sha256"] == artifact.body_sha256
    assert artifact.manifest["watermark"] == "WM-DEMO-0002"
    assert artifact.manifest_bytes().endswith(b"\n")


def test_stripped_watermark_is_reported(seeded):
    """Re-rendering the CSV without the watermark column fails verification."""
    artifact = export_chain(
        _rows(seeded),
        org_id=str(seeded.tenant.org_id),
        exported_by="auditor@example.test",
        watermark="WM-DEMO-0003",
    )
    stripped = artifact.body.replace(b",WM-DEMO-0003", b"").replace(b" watermark=WM-DEMO-0003", b"")
    problems = verify_export(reattach_body(artifact, stripped))
    assert problems, "a stripped export must not pass verification"
    assert any("watermark" in problem for problem in problems), problems
    assert any("digest" in problem for problem in problems), problems


def test_edited_export_with_the_watermark_kept_still_fails_the_digest(seeded):
    """Keeping the watermark is not enough: the body digest catches the edit."""
    artifact = export_chain(
        _rows(seeded),
        org_id=str(seeded.tenant.org_id),
        exported_by="auditor@example.test",
        watermark="WM-DEMO-0004",
    )
    tampered = artifact.body.replace(b"member-0000", b"member-9999")
    problems = verify_export(reattach_body(artifact, tampered))
    assert problems == ["export body digest does not match the manifest"], problems

