"""Append-only writer: the only sanctioned way to add audit records."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

import sqlalchemy as sa

from audit.chain import GENESIS_HASH, materialize, record_hash
from audit.schema import audit_log


@dataclass(frozen=True)
class AppendedRecord:
    id: uuid.UUID
    org_id: uuid.UUID
    chain_seq: int
    record_hash: str
    prev_hash: str


class AuditWriter:
    """Append audit records onto the tail of a tenant chain.

    The writer never issues UPDATE or DELETE: those are refused by the table
    guards. A record that has to be corrected is compensated by appending a
    new record, which is the behaviour the verifier expects.
    """

    def __init__(self, conn: sa.Connection) -> None:
        self._conn = conn

    def tail(self, org_id: uuid.UUID) -> tuple[int, str]:
        row = self._conn.execute(
            sa.select(audit_log.c.chain_seq, audit_log.c.record_hash)
            .where(audit_log.c.org_id == org_id)
            .order_by(audit_log.c.chain_seq.desc())
            .limit(1)
        ).first()
        if row is None:
            return -1, GENESIS_HASH
        return int(row[0]), str(row[1])

    def append(
        self,
        *,
        org_id: uuid.UUID,
        site_id: uuid.UUID,
        actor: str,
        action: str,
        resource_type: str,
        resource_id: str,
        payload: Mapping[str, Any] | None = None,
        created_by: str | None = None,
        created_at: datetime | None = None,
    ) -> AppendedRecord:
        last_seq, prev_hash = self.tail(org_id)
        seq = last_seq + 1
        stamp = created_at or datetime.now(timezone.utc)
        material = materialize(
            chain_seq=seq,
            org_id=str(org_id),
            site_id=str(site_id),
            created_at=stamp,
            created_by=created_by,
            actor=actor,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            payload=payload,
        )
        digest = record_hash(prev_hash, material)
        record_id = uuid.uuid4()
        self._conn.execute(
            audit_log.insert().values(
                id=record_id,
                org_id=org_id,
                site_id=site_id,
                chain_seq=seq,
                created_at=stamp,
                created_by=created_by,
                updated_at=None,
                deleted_at=None,
                actor=actor,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                payload=dict(payload or {}),
                prev_hash=prev_hash,
                record_hash=digest,
            )
        )
        return AppendedRecord(
            id=record_id,
            org_id=org_id,
            chain_seq=seq,
            record_hash=digest,
            prev_hash=prev_hash,
        )

    def append_batch(self, org_id: uuid.UUID, site_id: uuid.UUID, specs: list[dict[str, Any]]) -> list[AppendedRecord]:
        return [self.append(org_id=org_id, site_id=site_id, **spec) for spec in specs]

