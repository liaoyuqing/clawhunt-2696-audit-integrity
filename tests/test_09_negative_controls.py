"""Negative controls: proof that the green results above are earned.

A suite that only asserts 'something was raised' can pass for the wrong
reason. Each test here removes the mechanism under test and shows the result
flips, so a reviewer can tell the guard - not a typo, not an unrelated
constraint - is what produces the rejection or the finding.
"""

from __future__ import annotations

import sqlalchemy as sa

from audit import verify as verify_module
from audit.schema import audit_log, guards_disabled
from audit.verify import verify_chain


def _first_id(conn, org_id):
    return conn.execute(
        sa.select(audit_log.c.id)
        .where(audit_log.c.org_id == org_id)
        .order_by(audit_log.c.chain_seq)
        .limit(1)
    ).scalar_one()


def test_control_update_succeeds_once_the_guard_is_removed(seeded):
    """S1 control: with the trigger disabled the identical UPDATE goes through."""
    with seeded.engine.begin() as conn:
        record_id = _first_id(conn, seeded.tenant.org_id)
        with guards_disabled(conn):
            result = conn.execute(
                audit_log.update().where(audit_log.c.id == record_id).values(actor="control@example.test")
            )
            assert result.rowcount == 1
        stored = conn.execute(
            sa.select(audit_log.c.actor).where(audit_log.c.id == record_id)
        ).scalar_one()
    assert stored == "control@example.test"


def test_control_delete_succeeds_once_the_guard_is_removed(seeded):
    """S2 control: with the trigger disabled the identical DELETE goes through."""
    with seeded.engine.begin() as conn:
        record_id = _first_id(conn, seeded.tenant.org_id)
        with guards_disabled(conn):
            result = conn.execute(audit_log.delete().where(audit_log.c.id == record_id))
            assert result.rowcount == 1
        remaining = conn.execute(
            sa.select(sa.func.count()).select_from(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id)
        ).scalar_one()
    assert remaining == 4


def test_control_a_fully_rehashed_chain_passes_the_verifier(seeded, tmp_path):
    """S3/S6 control: the chain alone cannot catch a *complete* re-hash.

    An attacker with DDL rights rewrites one record and recomputes every
    downstream digest, so the chain is internally consistent and the verifier
    says OK. That is stated as a limitation, not hidden: the anchor taken
    before the edit (a sealed archive segment and an exported manifest) still
    disagrees, and those two checks are what actually catch this case.
    """
    from audit.archive import verify_archive, write_archive
    from audit.chain import GENESIS_HASH, material_from_row, record_hash
    from audit.export import export_chain, reattach_body, verify_export

    with seeded.engine.connect() as conn:
        before = [dict(row) for row in conn.execute(
            sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
        ).mappings().all()]

    archive_dir = tmp_path / "anchor-archive"
    write_archive(archive_dir, _as_json(before), org_id=str(seeded.tenant.org_id), segment_size=2)
    export = export_chain(
        _as_json(before),
        org_id=str(seeded.tenant.org_id),
        exported_by="auditor@example.test",
        watermark="WM-CONTROL-9",
    )

    with seeded.engine.begin() as conn:
        with guards_disabled(conn):
            conn.execute(
                audit_log.update()
                .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 2)
                .values(action="member.deleted")
            )
            rows = conn.execute(
                sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
            ).mappings().all()
            prev = GENESIS_HASH
            for row in rows:
                digest = record_hash(prev, material_from_row(row))
                conn.execute(
                    audit_log.update()
                    .where(audit_log.c.id == row["id"])
                    .values(prev_hash=prev, record_hash=digest)
                )
                prev = digest

    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert report.ok, "a fully re-hashed chain is internally consistent by construction"

    # The archive is itself intact - it was sealed before the edit - so the
    # anchor is not the archive's self-check but the *comparison* between the
    # sealed copy and the live rows.
    assert verify_archive(archive_dir) == []
    from audit.archive import read_archive_records

    sealed = read_archive_records(archive_dir)
    with seeded.engine.connect() as conn:
        live = _as_json([dict(row) for row in conn.execute(
            sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
        ).mappings().all()])
    assert [record["action"] for record in sealed][2] == "member.profile.update"
    assert [record["action"] for record in live][2] == "member.deleted"
    assert sealed[2] != live[2], "the sealed anchor must disagree with the rewritten row"

    drifted = verify_export(reattach_body(export, export.body.replace(b"member.profile.update", b"member.deleted")))
    assert drifted, "the export manifest is the anchor that notices the rewrite"
    assert any("digest" in problem for problem in drifted), drifted


def _as_json(records):
    """Serialise rows the way the archive and export modules expect."""
    out = []
    for record in records:
        item = dict(record)
        for key in ("id", "org_id", "site_id"):
            if key in item and item[key] is not None:
                item[key] = str(item[key])
        if hasattr(item.get("created_at"), "isoformat"):
            item["created_at"] = item["created_at"].isoformat()
        out.append(item)
    return out


def test_control_verifier_reports_every_broken_position(seeded):
    """Three separate edits produce three findings, not one lumped failure."""
    with seeded.engine.begin() as conn:
        ids = conn.execute(
            sa.select(audit_log.c.id, audit_log.c.chain_seq)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq.in_([0, 2, 4]))
            .order_by(audit_log.c.chain_seq)
        ).all()
        with guards_disabled(conn):
            for record_id, _seq in ids:
                conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(actor="multi@example.test"))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    positions = sorted(f.chain_seq for f in report.findings if f.kind == "record_hash_mismatch")
    assert positions == [0, 2, 4], report.summary()