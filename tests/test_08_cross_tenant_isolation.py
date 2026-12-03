"""Cross-tenant control: a chain is never validated against another tenant."""

from __future__ import annotations

import uuid

import pytest
import sqlalchemy as sa

from audit.schema import audit_log, guards_disabled
from audit.verify import verify_chain
from audit.writer import AuditWriter


def test_two_tenants_keep_independent_chains(db):
    """Both chains start at seq 0 and verify on their own."""
    other = uuid.uuid4()
    with db.engine.begin() as conn:
        writer = AuditWriter(conn)
        for org in (db.tenant.org_id, other):
            writer.append(
                org_id=org,
                site_id=db.tenant.site_id,
                actor="system@example.test",
                action="org.created",
                resource_type="org",
                resource_id=str(org),
                payload={"seed": True},
            )
    with db.engine.connect() as conn:
        first = verify_chain(conn, db.tenant.org_id)
        second = verify_chain(conn, other)
    assert first.ok and second.ok, (first.summary(), second.summary())
    assert first.checked == second.checked == 1


def test_an_empty_tenant_is_reported_not_silently_passed(db):
    """A tenant with no records yields an explicit finding."""
    with db.engine.connect() as conn:
        report = verify_chain(conn, uuid.uuid4())
    assert report.has("empty_chain")


def test_tampering_one_tenant_does_not_corrupt_the_other(db):
    """The negative control: break A, B must still verify, A must not."""
    other = uuid.uuid4()
    with db.engine.begin() as conn:
        writer = AuditWriter(conn)
        for org in (db.tenant.org_id, other):
            for index in range(3):
                writer.append(
                    org_id=org,
                    site_id=db.tenant.site_id,
                    actor=f"operator-{index}@example.test",
                    action="member.tag.add",
                    resource_type="member",
                    resource_id=f"member-{index:04d}",
                    payload={"tag": f"cohort-{index}"},
                )
    with db.engine.begin() as conn:
        victim = conn.execute(
            sa.select(audit_log.c.id).where(
                audit_log.c.org_id == db.tenant.org_id, audit_log.c.chain_seq == 1
            )
        ).scalar_one()
        with guards_disabled(conn):
            conn.execute(audit_log.update().where(audit_log.c.id == victim).values(action="member.tag.remove"))
    with db.engine.connect() as conn:
        broken = verify_chain(conn, db.tenant.org_id)
        healthy = verify_chain(conn, other)
    assert broken.has("record_hash_mismatch")
    assert healthy.ok, healthy.summary()


def test_forgery_cannot_hide_by_claiming_another_org(db):
    """A forged row carrying another org_id is still refused by that chain."""
    other = uuid.uuid4()
    with db.engine.begin() as conn:
        writer = AuditWriter(conn)
        writer.append(
            org_id=other,
            site_id=db.tenant.site_id,
            actor="system@example.test",
            action="org.created",
            resource_type="org",
            resource_id=str(other),
            payload={"seed": True},
        )
        with pytest.raises(sa.exc.DBAPIError):
            conn.execute(
                audit_log.insert().values(
                    id=uuid.uuid4(),
                    org_id=other,
                    site_id=db.tenant.site_id,
                    chain_seq=5,
                    created_at=sa.func.now(),
                    actor="attacker@example.test",
                    action="org.deleted",
                    resource_type="org",
                    resource_id=str(other),
                    payload={},
                    prev_hash="0" * 64,
                    record_hash="0" * 64,
                )
            )

