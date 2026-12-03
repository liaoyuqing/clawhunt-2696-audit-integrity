"""Hash-chain primitives for the append-only audit log.

Every record commits to the digest of its predecessor, so a single altered,
inserted or removed record invalidates the rest of the chain from that point
on. The chain scope is one ``org_id``; ``chain_seq`` is dense and starts at 0.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from audit.canonical import canonical_json, iso_timestamp, sha256_hex

GENESIS_HASH = "0" * 64


def materialize(
    *,
    chain_seq: int,
    org_id: str,
    site_id: str,
    created_at: datetime,
    created_by: str | None,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str,
    payload: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Build the exact mapping that is hashed for one record.

    The mapping deliberately excludes ``record_hash`` (a digest cannot cover
    itself) and the mutable bookkeeping columns ``updated_at`` / ``deleted_at``:
    the table refuses those writes anyway.
    """
    return {
        "chain_seq": int(chain_seq),
        "org_id": str(org_id),
        "site_id": str(site_id),
        "created_at": iso_timestamp(created_at),
        "created_by": None if created_by is None else str(created_by),
        "actor": str(actor),
        "action": str(action),
        "resource_type": str(resource_type),
        "resource_id": str(resource_id),
        "payload": dict(payload or {}),
    }


def record_hash(prev_hash: str, material: Mapping[str, Any]) -> str:
    """Return the digest of ``material`` bound to its predecessor digest."""
    return sha256_hex(prev_hash + "\n" + canonical_json(material))


def material_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Rebuild the hashed mapping from a database row (or any mapping)."""
    payload = row.get("payload") or {}
    if isinstance(payload, str):
        import json

        payload = json.loads(payload)
    return materialize(
        chain_seq=int(row["chain_seq"]),
        org_id=str(row["org_id"]),
        site_id=str(row["site_id"]),
        created_at=row["created_at"],
        created_by=row.get("created_by"),
        actor=row["actor"],
        action=row["action"],
        resource_type=row["resource_type"],
        resource_id=row["resource_id"],
        payload=payload,
    )

