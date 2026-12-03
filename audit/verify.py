"""Chain verifier: re-derives every digest and reports what broke."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import sqlalchemy as sa

from audit.chain import GENESIS_HASH, material_from_row, record_hash
from audit.schema import audit_log


@dataclass(frozen=True)
class Finding:
    """One defect, positioned so a failure points at a single record."""

    kind: str
    chain_seq: int | None
    record_id: str | None
    detail: str

    def __str__(self) -> str:
        where = "seq=%s" % (self.chain_seq,)
        if self.record_id:
            where += " id=%s" % self.record_id
        return f"[{self.kind}] {where}: {self.detail}"


@dataclass
class VerificationReport:
    org_id: str
    checked: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def kinds(self) -> list[str]:
        return [finding.kind for finding in self.findings]

    def has(self, kind: str) -> bool:
        return any(finding.kind == kind for finding in self.findings)

    def summary(self) -> str:
        if self.ok:
            return f"chain for {self.org_id} intact ({self.checked} records)"
        return "; ".join(str(finding) for finding in self.findings)


def _as_rows(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for record in records:
        row = dict(record)
        if "payload" in row and isinstance(row["payload"], str):
            import json

            row["payload"] = json.loads(row["payload"])
        rows.append(row)
    return rows


def verify_records(org_id: str | uuid.UUID, records: Sequence[Mapping[str, Any]]) -> VerificationReport:
    """Verify ``records`` (already ordered by ``chain_seq``) as one chain."""
    report = VerificationReport(org_id=str(org_id))
    rows = sorted(_as_rows(records), key=lambda r: int(r["chain_seq"]))
    report.checked = len(rows)

    expected_prev = GENESIS_HASH
    expected_seq = 0
    for row in rows:
        seq = int(row["chain_seq"])
        record_id = str(row.get("id"))
        if seq != expected_seq:
            report.findings.append(
                Finding("sequence_gap", seq, record_id, f"expected chain_seq {expected_seq}, found {seq}")
            )
        stored_prev = str(row["prev_hash"])
        if stored_prev != expected_prev:
            report.findings.append(
                Finding(
                    "prev_hash_mismatch",
                    seq,
                    record_id,
                    f"prev_hash {stored_prev} does not match the digest of the preceding record ({expected_prev})",
                )
            )
        recomputed = record_hash(stored_prev, material_from_row(row))
        if recomputed != str(row["record_hash"]):
            report.findings.append(
                Finding(
                    "record_hash_mismatch",
                    seq,
                    record_id,
                    f"stored record_hash {row['record_hash']} != recomputed {recomputed}",
                )
            )
        expected_prev = str(row["record_hash"])
        expected_seq = seq + 1
    if not rows:
        report.findings.append(Finding("empty_chain", None, None, "no records for this tenant"))
    return report


def verify_chain(conn: sa.Connection, org_id: uuid.UUID) -> VerificationReport:
    """Load the tenant chain from ``conn`` and verify it."""
    rows = conn.execute(
        sa.select(audit_log).where(audit_log.c.org_id == org_id).order_by(audit_log.c.chain_seq)
    ).mappings().all()
    return verify_records(org_id, rows)

