"""Scenario 1 - a direct UPDATE of an audit record is refused by the table."""

from __future__ import annotations

import pytest
import sqlalchemy as sa

from audit.schema import audit_log


def _first_record_id(conn, org_id):
    return conn.execute(
        sa.select(audit_log.c.id)
        .where(audit_log.c.org_id == org_id)
        .order_by(audit_log.c.chain_seq)
        .limit(1)
    ).scalar_one()


def test_update_of_payload_is_refused(seeded):
    """UPDATE audit_log SET payload = ... must abort, not silently succeed."""
    with seeded.engine.begin() as conn:
        record_id = _first_record_id(conn, seeded.tenant.org_id)
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(
                audit_log.update()
                .where(audit_log.c.id == record_id)
                .values(payload={"field": "display_name", "from": "sample-0", "to": "tampered"})
            )
    message = str(caught.value).lower()
    assert "append-only" in message, message
    assert "update" in message, message


def test_update_of_actor_and_timestamp_is_refused(seeded):
    """The guard is not column-specific: any UPDATE is rejected."""
    with seeded.engine.begin() as conn:
        record_id = _first_record_id(conn, seeded.tenant.org_id)
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(
                audit_log.update()
                .where(audit_log.c.id == record_id)
                .values(actor="someone-else@example.test")
            )
    assert "append-only" in str(caught.value).lower()


def test_soft_delete_via_deleted_at_is_refused(seeded):
    """The shared deleted_at soft-delete column cannot be used to hide a record."""
    from datetime import datetime, timezone

    with seeded.engine.begin() as conn:
        record_id = _first_record_id(conn, seeded.tenant.org_id)
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(
                audit_log.update()
                .where(audit_log.c.id == record_id)
                .values(deleted_at=datetime.now(timezone.utc))
            )
    assert "append-only" in str(caught.value).lower()


def test_chain_is_unchanged_after_the_rejected_writes(seeded):
    """After three refused UPDATEs the chain still verifies end to end."""
    from audit.verify import verify_chain

    with seeded.engine.begin() as conn:
        record_id = _first_record_id(conn, seeded.tenant.org_id)
        for _ in range(3):
            with pytest.raises(sa.exc.DBAPIError):
                conn.execute(audit_log.update().where(audit_log.c.id == record_id).values(actor="x"))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert report.ok, report.summary()
    assert report.checked == 5

