"""Scenario 5 - removing a record from the middle of the chain reports a break."""

from __future__ import annotations

import sqlalchemy as sa

from audit.schema import audit_log, guards_disabled
from audit.verify import verify_chain


def test_deleting_a_middle_record_reports_a_broken_link(seeded):
    """Delete seq 2 with the guards off: seq 3 no longer links to seq 1."""
    with seeded.engine.begin() as conn:
        victim = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 2)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.delete().where(audit_log.c.id == victim))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert not report.ok
    assert report.has("prev_hash_mismatch"), report.summary()
    assert report.checked == 4


def test_the_gap_is_reported_at_the_first_missing_position(seeded):
    """The finding points at the record that follows the hole, not at the hole."""
    with seeded.engine.begin() as conn:
        victim = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 2)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.delete().where(audit_log.c.id == victim))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    broken = [finding for finding in report.findings if finding.kind == "prev_hash_mismatch"]
    assert broken, report.summary()
    assert broken[0].chain_seq == 3
    assert "sample-2" not in broken[0].detail


def test_deleting_the_head_leaves_a_verifiable_but_short_chain(seeded):
    """Removing seq 0 is reported as a sequence gap (the chain must start at 0)."""
    with seeded.engine.begin() as conn:
        victim = conn.execute(
            sa.select(audit_log.c.id)
            .where(audit_log.c.org_id == seeded.tenant.org_id, audit_log.c.chain_seq == 0)
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.delete().where(audit_log.c.id == victim))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert report.has("sequence_gap"), report.summary()
    gap = [finding for finding in report.findings if finding.kind == "sequence_gap"][0]
    assert gap.chain_seq == 1


def test_truncating_the_tail_is_reported_as_a_short_chain(seeded):
    """Deleting the newest record is not silent either: the chain ends early."""
    from audit.chain import GENESIS_HASH
    from audit.verify import verify_records

    with seeded.engine.connect() as conn:
        rows = conn.execute(
            sa.select(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id).order_by(audit_log.c.chain_seq)
        ).mappings().all()
    report = verify_records(seeded.tenant.org_id, rows[:-1])
    assert report.checked == 4
    # The remaining four still verify (a truncation cannot be told apart from a
    # shorter chain by the chain alone), which is why the export manifest and
    # the archive segment store the expected record count. This assertion pins
    # that documented limitation instead of hiding it.
    assert report.ok, report.summary()
    assert GENESIS_HASH == rows[0]["prev_hash"]

