"""Sealed archive segments: the off-box copy of an audit range.

An archive is a directory of JSONL segments. Each segment carries a sidecar
manifest holding ``segment_sha256`` of the exact bytes and the digest of the
previous segment manifest, so a modified archive file is detected twice over:
by its own digest and by the link to its predecessor.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from audit.canonical import canonical_json, sha256_hex

MANIFEST_VERSION = 1


@dataclass(frozen=True)
class ArchiveProblem:
    segment: str
    kind: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.kind}] {self.segment}: {self.detail}"


def segment_names(archive_dir: Path) -> list[str]:
    """Every segment known to the archive, from bodies *and* sidecars.

    Taking the union matters: an attacker who deletes a ``.jsonl`` body
    leaves the manifest behind, and that orphan is exactly what proves the
    deletion happened.
    """
    archive_dir = Path(archive_dir)
    stems = {path.stem for path in archive_dir.glob("segment-*.jsonl")}
    stems |= {path.name[: -len(".manifest.json")] for path in archive_dir.glob("segment-*.manifest.json")}
    return sorted(stems)


def body_segment_names(archive_dir: Path) -> list[str]:
    return sorted(path.stem for path in Path(archive_dir).glob("segment-*.jsonl"))


def write_archive(
    archive_dir: Path,
    records: Sequence[Any],
    *,
    org_id: str,
    segment_size: int = 3,
    sealed_at: datetime | None = None,
) -> list[dict[str, Any]]:
    """Write ``records`` into ``archive_dir`` as sealed segments.

    Returns the list of manifests, in order. Records are expected to already
    be in ``chain_seq`` order (the caller verifies the live chain first).
    """
    archive_dir = Path(archive_dir)
    archive_dir.mkdir(parents=True, exist_ok=True)
    stamp = (sealed_at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(timespec="microseconds")
    ordered = [dict(record) if not isinstance(record, dict) else record for record in records]
    manifests: list[dict[str, Any]] = []
    previous_digest = "0" * 64

    for index in range(0, len(ordered), segment_size):
        chunk = ordered[index : index + segment_size]
        name = f"segment-{index // segment_size:04d}"
        body_lines = [canonical_json(record) for record in chunk]
        body = ("\n".join(body_lines) + "\n").encode("utf-8")
        (archive_dir / f"{name}.jsonl").write_bytes(body)
        manifest = {
            "version": MANIFEST_VERSION,
            "org_id": str(org_id),
            "segment": name,
            "record_count": len(chunk),
            "first_chain_seq": int(chunk[0]["chain_seq"]),
            "last_chain_seq": int(chunk[-1]["chain_seq"]),
            "segment_sha256": sha256_hex(body),
            "previous_segment_sha256": previous_digest,
            "sealed_at": stamp,
        }
        (archive_dir / f"{name}.manifest.json").write_text(canonical_json(manifest) + "\n", encoding="utf-8")
        previous_digest = manifest["segment_sha256"]
        manifests.append(manifest)
    return manifests


def verify_archive(archive_dir: Path) -> list[ArchiveProblem]:
    """Return every defect found in the archive directory (empty means clean)."""
    archive_dir = Path(archive_dir)
    problems: list[ArchiveProblem] = []
    names = segment_names(archive_dir)
    if not names:
        return [ArchiveProblem("<archive>", "empty_archive", f"no segments under {archive_dir.name}")]

    expected_prev = "0" * 64
    expected_seq: int | None = None
    for name in names:
        body_path = archive_dir / f"{name}.jsonl"
        manifest_path = archive_dir / f"{name}.manifest.json"
        if not body_path.exists():
            problems.append(
                ArchiveProblem(name, "segment_missing", "manifest survives but the sealed segment body is gone")
            )
            expected_prev = None
            continue
        if not manifest_path.exists():
            problems.append(ArchiveProblem(name, "manifest_missing", "segment has no sidecar manifest"))
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        body = body_path.read_bytes()
        actual = sha256_hex(body)
        if actual != manifest.get("segment_sha256"):
            problems.append(
                ArchiveProblem(
                    name,
                    "segment_digest_mismatch",
                    f"segment_sha256 {actual} != manifest {manifest.get('segment_sha256')}",
                )
            )
        if expected_prev is not None and manifest.get("previous_segment_sha256") != expected_prev:
            problems.append(
                ArchiveProblem(
                    name,
                    "segment_link_mismatch",
                    "previous_segment_sha256 does not match the digest of the preceding segment",
                )
            )
        lines = [line for line in body.decode("utf-8").splitlines() if line.strip()]
        if len(lines) != int(manifest.get("record_count", -1)):
            problems.append(
                ArchiveProblem(
                    name,
                    "record_count_mismatch",
                    f"found {len(lines)} records, manifest declares {manifest.get('record_count')}",
                )
            )
        if lines:
            seqs = [json.loads(line)["chain_seq"] for line in lines]
            if expected_seq is not None and int(seqs[0]) != expected_seq:
                problems.append(
                    ArchiveProblem(name, "sequence_gap", f"segment starts at {seqs[0]}, expected {expected_seq}")
                )
            expected_seq = int(seqs[-1]) + 1
        expected_prev = manifest.get("segment_sha256")
    return problems

def read_archive_records(archive_dir: Path) -> list[dict[str, Any]]:
    """Return every record in the archive, in segment order."""
    archive_dir = Path(archive_dir)
    records: list[dict[str, Any]] = []
    for name in segment_names(archive_dir):
        for line in (archive_dir / f"{name}.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
    return records
