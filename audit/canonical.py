"""Deterministic serialisation used by every digest in this package.

Audit evidence must hash to the same value on a laptop, in CI and on the
target deployment, therefore the byte layout is fixed here and nowhere else:

* keys sorted, no whitespace, UTF-8, ``ensure_ascii=False``
* timestamps normalised to UTC with microsecond precision
* payload objects are recursively normalised (tuples become lists)
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def iso_timestamp(value: datetime) -> str:
    """Return ``value`` as an ISO-8601 UTC string with microsecond precision."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def normalise(value: Any) -> Any:
    """Convert ``value`` into a JSON-safe structure with stable ordering."""
    if isinstance(value, datetime):
        return iso_timestamp(value)
    if isinstance(value, dict):
        return {str(key): normalise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [normalise(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    """Serialise ``value`` deterministically, suitable for hashing."""
    return json.dumps(
        normalise(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def sha256_hex(payload: str | bytes) -> str:
    """Return the lowercase hex SHA-256 of ``payload``."""
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return hashlib.sha256(data).hexdigest()

