"""Scenario 4 - an inserted forged record breaks the chain, and the tail guard refuses it."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
import sqlalchemy as sa

from audit.chain import GENESIS_HASH, materialize, record_hash
from audit.schema import audit_log, guards_disabled
from audit.verify import verify_chain


def _forged_values(seeded, *, chain_seq, prev_hash, actor="attacker@example.test"):
    stamp = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    material = materialize(
        chain_seq=chain_seq,
        org_id=str(seeded.tenant.org_id),
        site_id=str(seeded.tenant.site_id),
        created_at=stamp,
        created_by=None,
        actor=actor,
        action="member.payment.adjust",
        resource_type="member",
        resource_id="member-0000",
        payload={"field": "credit", "to": 999999},
    )
    return dict(
        id=uuid.uuid4(),
        org_id=seeded.tenant.org_id,
        site_id=seeded.tenant.site_id,
        chain_seq=chain_seq,
        created_at=stamp,
        created_by=None,
        updated_at=None,
        deleted_at=None,
        actor=actor,
        action="member.payment.adjust",
        resource_type="member",
        resource_id="member-0000",
        payload={"field": "credit", "to": 999999},
        prev_hash=prev_hash,
        record_hash=record_hash(prev_hash, material),
    )


def test_tail_guard_refuses_an_append_with_a_wrong_prev_hash(seeded):
    """Even a correctly self-hashed record is refused if it does not link."""
    with seeded.engine.begin() as conn:
        values = _forged_values(seeded, chain_seq=5, prev_hash=GENESIS_HASH)
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(audit_log.insert().values(**values))
    message = str(caught.value).lower()
    assert "prev_hash" in message or "expects" in message, message


def test_tail_guard_refuses_a_skipped_sequence_number(seeded):
    """An append that jumps the sequence (5 -> 9) is refused."""
    with seeded.engine.begin() as conn:
        tail = conn.execute(
            sa.select(audit_log.c.record_hash)
            .where(audit_log.c.org_id == seeded.tenant.org_id)
            .order_by(audit_log.c.chain_seq.desc())
            .limit(1)
        ).scalar_one()
        values = _forged_values(seeded, chain_seq=9, prev_hash=str(tail))
        with pytest.raises(sa.exc.DBAPIError) as caught:
            conn.execute(audit_log.insert().values(**values))
    assert "seq" in str(caught.value).lower(), str(caught.value)


def test_forged_record_inserted_with_guards_off_breaks_the_chain(seeded):
    """Insert a self-consistent forgery mid-chain; the verifier still catches it."""
    with seeded.engine.begin() as conn:
        with guards_disabled(conn):
            values = _forged_values(seeded, chain_seq=5, prev_hash=GENESIS_HASH)
            conn.execute(audit_log.insert().values(**values))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert not report.ok
    assert report.has("prev_hash_mismatch"), report.summary()
    broken = [finding for finding in report.findings if finding.kind == "prev_hash_mismatch"]
    assert broken[0].chain_seq == 5, report.summary()
    assert "genesis" in broken[0].detail.lower() or "does not match" in broken[0].detail.lower()


def test_forged_record_with_recomputed_digest_is_still_detected(seeded):
    """A forgery that recomputes its own digest cannot repair the broken link."""
    with seeded.engine.begin() as conn:
        tail = conn.execute(
            sa.select(audit_log.c.chain_seq, audit_log.c.record_hash)
            .where(audit_log.c.org_id == seeded.tenant.org_id)
            .order_by(audit_log.c.chain_seq.desc())
            .limit(1)
        ).one()
        with guards_disabled(conn):
            fake_tail = "f" * 64
            values = _forged_values(seeded, chain_seq=int(tail[0]) + 1, prev_hash=fake_tail)
            conn.execute(audit_log.insert().values(**values))
    with seeded.engine.connect() as conn:
        report = verify_chain(conn, seeded.tenant.org_id)
    assert report.has("prev_hash_mismatch"), report.summary()
    detail = [f for f in report.findings if f.kind == "prev_hash_mismatch"][0].detail
    assert "f" * 64 in detail

