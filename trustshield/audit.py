"""Verdict commit and audit record.

Every email gets exactly one JSON Lines record. Records are hash-chained: each
stores the SHA-256 of the previous record, so deleting, reordering or editing a
past record breaks the chain and `verify_chain` reports where.
"""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._prev = GENESIS
        self._seen: set[str] = set()
        if self.path and self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._prev = rec["record_hash"]
                    self._seen.add(rec["body"]["email_id"])

    def has(self, email_id: str) -> bool:
        return email_id in self._seen

    def commit(self, body: dict) -> dict:
        """Append one record. Refuses a second verdict for the same email ID."""
        with self._lock:
            if body["email_id"] in self._seen:
                raise ValueError(f"email {body['email_id']} already has a verdict")
            rec = {"prev_hash": self._prev, "body": body,
                   "record_hash": _digest(self._prev, body)}
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a") as f:
                    f.write(json.dumps(rec, default=str) + "\n")
            self._prev = rec["record_hash"]
            self._seen.add(body["email_id"])
            return rec


def verify_chain(path: str | Path) -> tuple[bool, str]:
    prev = GENESIS
    for i, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec["prev_hash"] != prev:
            return False, f"line {i}: prev_hash does not match the previous record"
        if _digest(prev, rec["body"]) != rec["record_hash"]:
            return False, f"line {i}: record contents were modified"
        prev = rec["record_hash"]
    return True, "chain intact"
