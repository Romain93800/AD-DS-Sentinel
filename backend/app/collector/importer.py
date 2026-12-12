"""Snapshot import: size limits, JSON parsing, schema validation, content hashing, gzip storage."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from pydantic import ValidationError

from ..config import get_settings
from .snapshot import SCHEMA_MAJOR, Snapshot


class SnapshotError(ValueError):
    pass


def parse_snapshot(raw: bytes) -> tuple[Snapshot, str]:
    """Validate raw JSON bytes. Returns (snapshot, sha256 of the raw content)."""
    if len(raw) > get_settings().max_snapshot_bytes:
        raise SnapshotError("Snapshot trop volumineux")
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    # PowerShell 5.1 "Out-File -Encoding utf8" writes a BOM
    text = raw.decode("utf-8-sig")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"JSON invalide : {exc}") from exc
    if not isinstance(data, dict):
        raise SnapshotError("Le snapshot doit être un objet JSON")
    version = str(data.get("schema_version", ""))
    try:
        major = int(version.split(".")[0])
    except ValueError:
        raise SnapshotError(f"schema_version absent ou invalide : {version!r}")
    if major != SCHEMA_MAJOR:
        raise SnapshotError(f"Version de schéma {version} non supportée (attendu {SCHEMA_MAJOR}.x)")
    try:
        snap = Snapshot.model_validate(data)
    except ValidationError as exc:
        errors = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:10])
        raise SnapshotError(f"Snapshot non conforme au schéma : {errors}") from exc
    if snap.domain is None:
        raise SnapshotError("Le module 'domain' est absent : impossible d'analyser ce snapshot")
    return snap, hashlib.sha256(text.encode()).hexdigest()


def store_snapshot(raw: bytes, sha256: str) -> Path:
    path = get_settings().snapshots_dir / f"{sha256}.json.gz"
    if not path.exists():
        if raw[:2] != b"\x1f\x8b":
            raw = gzip.compress(raw)
        path.write_bytes(raw)
    return path


def load_snapshot(path: str | Path) -> Snapshot:
    snap, _ = parse_snapshot(Path(path).read_bytes())
    return snap
