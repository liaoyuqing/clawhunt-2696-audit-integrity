"""Watermarked audit export (CSV + detached manifest)."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

from audit.canonical import canonical_json, sha256_hex

EXPORT_COLUMNS = (
    "chain_seq",
    "created_at",
    "actor",
    "action",
    "resource_type",
    "resource_id",
    "prev_hash",
    "record_hash",
)


@dataclass(frozen=True)
class ExportArtifact:
    """A watermarked export plus the manifest that proves where it came from."""

    body: bytes
    watermark: str
    manifest: dict[str, Any]

    @property
    def body_sha256(self) -> str:
        return sha256_hex(self.body)

    def manifest_bytes(self) -> bytes:
        return (canonical_json(self.manifest) + "\n").encode("utf-8")


def export_chain(
    records: Sequence[Any],
    *,
    org_id: str,
    exported_by: str,
    watermark: str,
    exported_at: datetime | None = None,
) -> ExportArtifact:
    """Render ``records`` as CSV carrying ``watermark`` on every line.

    The watermark is emitted in two places on purpose: as a trailing CSV
    column (survives spreadsheet import, greppable after a column shift) and
    as a ``#`` comment banner that plain ``grep`` finds without a CSV parser.
    """
    stamp = exported_at or datetime.now(timezone.utc)
    buffer = io.StringIO(newline="")
    buffer.write(f"# audit export org={org_id} exported_by={exported_by} watermark={watermark}\n")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(list(EXPORT_COLUMNS) + ["watermark"])
    for record in records:
        row = record if isinstance(record, dict) else dict(record)
        writer.writerow(
            [
                row["chain_seq"],
                row["created_at"],
                row["actor"],
                row["action"],
                row["resource_type"],
                row["resource_id"],
                row["prev_hash"],
                row["record_hash"],
                watermark,
            ]
        )
    body = buffer.getvalue().encode("utf-8")
    manifest = {
        "org_id": str(org_id),
        "exported_by": exported_by,
        "exported_at": stamp.astimezone(timezone.utc).isoformat(timespec="microseconds"),
        "watermark": watermark,
        "record_count": len(list(records)),
        "body_sha256": sha256_hex(body),
        "format": "csv",
        "version": 1,
    }
    return ExportArtifact(body=body, watermark=watermark, manifest=manifest)


def verify_export(artifact: ExportArtifact) -> list[str]:
    """Return the list of problems with ``artifact`` (empty means intact)."""
    problems: list[str] = []
    text = artifact.body.decode("utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        problems.append("export body is empty")
        return problems
    if artifact.watermark not in lines[0]:
        problems.append("watermark banner missing from the export header")
    reader = csv.reader(lines[1:])
    rows = [row for row in reader]
    if len(rows) < 2:
        problems.append("export has no data rows")
    else:
        header, data_rows = rows[0], rows[1:]
        if not header or header[-1] != "watermark":
            problems.append("export is missing the trailing watermark column")
        for index, row in enumerate(data_rows):
            if not row or row[-1] != artifact.watermark:
                problems.append(f"watermark missing on export record {index}")
    if sha256_hex(artifact.body) != artifact.manifest.get("body_sha256"):
        problems.append("export body digest does not match the manifest")
    return problems


def reattach_body(artifact: ExportArtifact, body: bytes) -> ExportArtifact:
    """Return ``artifact`` with ``body`` swapped in, manifest kept as-is.

    Used by the watermark/export tests to model "someone edited the exported
    file after the fact"; the manifest digest is what catches it.
    """
    return ExportArtifact(body=body, watermark=artifact.watermark, manifest=artifact.manifest)
