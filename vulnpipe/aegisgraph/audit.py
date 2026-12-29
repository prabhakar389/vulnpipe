"""Tamper-evident SHA-256 hash-chained audit log for AegisGraph."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Optional, Tuple, Union

from ..safety import VulnPipeError, _NOFOLLOW, _SECRET_KEYS

GENESIS_HASH = "0" * 64


def _compute_hash(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)
    digest = hashlib.sha256(f"{prev_hash}:{canonical}".encode("utf-8")).hexdigest()
    return digest


class HashChainedAuditLog:
    """Append-only JSONL audit trail where each line commits to the previous hash.

    Modifying, deleting, or reordering any historical line breaks chain verification.
    """

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    def _last_hash(self) -> str:
        if not self.path.is_file():
            return GENESIS_HASH
        if self.path.is_symlink():
            raise VulnPipeError(f"Refusing to read symlinked audit log: {self.path}")
        last = ""
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last = stripped
        if not last:
            return GENESIS_HASH
        try:
            obj = json.loads(last)
            return str(obj.get("hash") or GENESIS_HASH)
        except json.JSONDecodeError as exc:
            raise VulnPipeError(f"Existing audit log is corrupted: {exc}") from exc

    def record(self, event: str, **fields) -> str:
        if self.path.is_symlink():
            raise VulnPipeError(f"Refusing to write audit log to symlink: {self.path}")
        safe = {k: v for k, v in fields.items() if k.lower().replace("-", "_") not in _SECRET_KEYS}
        prev_hash = self._last_hash()
        body = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "prev_hash": prev_hash,
            **safe,
        }
        entry_hash = _compute_hash(prev_hash, body)
        entry = {**body, "hash": entry_hash}
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=True)

        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
        except OSError as exc:
            raise VulnPipeError(f"Cannot write audit log {self.path}: {exc.strerror}") from exc
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        return entry_hash


def verify_audit_chain(path: Union[str, Path]) -> Tuple[bool, int, Optional[str]]:
    """Verify every hash link in an audit log file.

    Returns (valid, entry_count, error_message).
    """
    p = Path(path)
    if not p.is_file():
        return False, 0, f"Audit log not found: {p}"
    if p.is_symlink():
        return False, 0, f"Refusing to verify symlinked audit log: {p}"

    prev = GENESIS_HASH
    count = 0
    with p.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {line_no}: invalid JSON ({exc})"
            if not isinstance(entry, dict) or "hash" not in entry or "prev_hash" not in entry:
                return False, count, f"Line {line_no}: missing hash chain fields"
            if entry["prev_hash"] != prev:
                return False, count, f"Line {line_no}: broken prev_hash link (possible tampering or deletion)"
            recorded = str(entry["hash"])
            body = {k: v for k, v in entry.items() if k != "hash"}
            expected = _compute_hash(prev, body)
            if recorded != expected:
                return False, count, f"Line {line_no}: hash mismatch (entry content was modified)"
            prev = recorded
            count += 1
    return True, count, None
