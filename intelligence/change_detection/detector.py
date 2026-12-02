"""Snapshot-based change detection; no network activity is performed here."""
from __future__ import annotations
import hashlib, json
from dataclasses import dataclass
from typing import Any

@dataclass(frozen=True)
class Change:
    fingerprint: str
    status: str  # added | changed | unchanged | removed
    before: dict[str, Any] | None
    after: dict[str, Any] | None

def fingerprint(record: dict[str, Any]) -> str:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()

def compare_snapshots(before: dict[str, dict], after: dict[str, dict]) -> list[Change]:
    changes = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old is None: status = "added"
        elif new is None: status = "removed"
        elif fingerprint(old) != fingerprint(new): status = "changed"
        else: status = "unchanged"
        changes.append(Change(key, status, old, new))
    return changes
