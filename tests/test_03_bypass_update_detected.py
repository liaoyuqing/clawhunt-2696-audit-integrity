"""Scenario 3 - bypassing the trigger by editing a row is caught by the verifier."""

from __future__ import annotations

import sqlalchemy as sa

from audit.chain import record_hash
from audit.schema import audit_log, guards_disabled
from audit.verify import verify_chain


def test_direct_row_rewrite_breaks_the_record_digest(seeded):
    """Rewrite one payload with the guards off; the digest no longer matches."""
    with seeded.engine.begin() as conn:
        record_id = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 2)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(
                audit_log.update()
                .where(audit_log.c.id == record_id)
                .values(payload={"field": "display_name", "from": "sample-2", "to": "attacker-chosen"})
            )
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert not report.ok
    assert report.has("record_hash_mismatch"), report.summary()
    off = [finding for finding in report.findings if finding.kind == "record_hash_mismatch"]
    assert [finding.chain_seq for finding in off] == [2], report.summary()


def test_rewrite_is_localised_to_the_edited_record(seeded):
    """Records before the edit stay trusted; only the edited row is reported."""
    with seeded.engine.begin() as conn:
        record_id = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 1)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(action="member.profile.delete"))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
        rows = conn.execute(
            sa.select(audit_log.c.chain_seq, audit_log.c.record_hash, audit_log.c.prev_hash, audit_log.c.org_id)
            .where(audit_log.c.org_id == seeded.tenant.org_id)
            .order_by(audit_log.c.chain_seq)
        ).all()
    # seq 1 no longer hashes to its stored digest; seq 2+ are untouched, and
    # their prev_hash still points at the *stored* digest of seq 1, so the only
    # finding is the edited record itself.
    assert report.kinds == ["record_hash_mismatch"], report.summary()
    assert report.findings[0].chain_seq == 1
    assert len(rows) == 5


def test_verifier_recomputes_and_reports_the_expected_digest(seeded):
    """The finding carries the recomputed digest so a failure is actionable."""
    with seeded.engine.begin() as conn:
        record_id = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 0)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(actor="forged@example.test"))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert report.findings, "tampering must produce at least one finding"
    detail = report.findings[0].detail
    assert "recomputed" in detail
    recomputed = detail.rsplit(" ", 1)[-1]
    assert len(recomputed) == 64 and int(recomputed, 16) >= 0


def test_guards_are_back_after_the_drill(seeded):
    """Dropping the guards is a drill, not an exit: writes are refused again."""
    with seeded.engine.begin() as conn:
        record_id = conn.execute(
            sa.select(audit_log.c.id).where(audit_log.c.org_id == seeded.tenant.org_id).limit(1)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(actor="drill@example.test"))
    with seeded.engine.begin() as conn:
        try:
            conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(actor="second-try@example.test"))
        except sa.exc.DBAPIError as error:
            assert "append-only" in str(error).lower()
        else:
            raise AssertionError("guard trigger was not restored after guards_disabled()")

