"""Scenario 2 - DELETE is refused by the table, including durable purge paths."""

from __future__ import annotations

import pytest
import sqlalchemy as sa

from audit.schema import audit_log


def test_delete_by_id_is_refused(seeded):
    """DELETE FROM audit_log WHERE id = ... must abort."""
    with seeded.engine.begin() as conn:
        record_id = conn.execute(
            sa.select(audit_log.c.id).where(audit_log.c.org_id == seeded.tenant.org_id).limit(1)
        ).scalar_one()
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(audit_log.delete().where(audit_log.c.id == record_id))
    message = str(caught.value).lower()
    assert "append-only" in message, message
    assert "delete" in message, message


def test_bulk_delete_of_a_tenant_is_refused(seeded):
    """A wide DELETE (whole tenant) is refused as well; nothing is dropped."""
    with seeded.engine.begin() as conn:
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(audit_log.delete().where(audit_log.c.org_id == seeded.tenant.org_id))
    assert "append-only" in str(caught.value).lower()


def test_all_five_records_survive_and_verify(seeded):
    """Both refused DELETEs leave the five-record chain intact and verifiable."""
    from audit.verify import verify_chain

    with seeded.engine.begin() as conn:
        with pytest.raises(sa.exc.DBAPIError):
            conn.execute(audit_log.delete().where(audit_log.c.org_id == seeded.tenant.org_id))
    with seeded.engine.connect() as conn:
        remaining = conn.execute(
            sa.select(sa.func.count()).select_from(audit_log).where(audit_log.c.org_id == seeded.tenant.org_id)
        ).scalar_one()
        report = verify_chain(conn, seeded.tenant.org_id)
    assert remaining == 5
    assert report.ok, report.summary()


def test_truncate_is_refused(seeded):
    """TRUNCATE is a statement-level verb, so it needs its own guard.

    SQLite has no TRUNCATE, so this case is asserted for PostgreSQL only; on
    SQLite the suite records it as a skip instead of pretending to run it.
    """
    if seeded.backend != "postgresql":
        pytest.skip("TRUNCATE is a PostgreSQL-only verb")
    with seeded.engine.connect() as conn:
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(sa.text("TRUNCATE audit_log"))
            conn.commit()
    assert "append-only" in str(caught.value).lower(), str(caught.value)

