"""Hardening helpers: scope guard, safe XML parsing, private file I/O, audit log.

Design rule: scanner output is UNTRUSTED. A hostile device can put anything in
its banner. Everything that comes out of a scan is size-limited, stripped of
control characters, and later HTML-escaped before it reaches a report.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Union


class VulnPipeError(Exception):
    """Base class for all expected, user-facing errors."""


class ScopeError(VulnPipeError):
    """Target is invalid, too large, public without consent, or not authorised."""


class ScanError(VulnPipeError):
    """A scanner failed, timed out, or is not installed."""


class ParseError(VulnPipeError):
    """Scanner output was malformed or looked malicious."""


# --------------------------------------------------------------------------- text

MAX_XML_BYTES = 100 * 1024 * 1024
# control chars (except \t \n) + bidi overrides / zero-width characters
_BAD_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def sanitize_text(value, max_len: int = 2000) -> str:
    """Strip control/bidi characters and cap length. Never raises."""
    if value is None:
        return ""
    text = _BAD_CHARS.sub("", str(value))
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "\u2026"
    return text


# --------------------------------------------------------------------------- scope

_ALLOWED_TARGET_CHARS = re.compile(r"[0-9A-Fa-f:./]+")
_ALWAYS_BLOCKED = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network"
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved / broadcast
        "169.254.0.0/16",  # link-local (includes cloud metadata endpoint)
        "::/128",
        "ff00::/8",
        "fe80::/10",
    )
]


def parse_targets(specs: Sequence[str], *, allow_public: bool = False, max_hosts: int = 256) -> List[str]:
    """Validate scan targets and return them normalised.

    Only literal IPs / CIDR ranges are accepted. Hostnames, option-looking strings
    ("-oN /tmp/x"), and anything with shell metacharacters are rejected outright,
    so a target can never be smuggled into a command line as an option.
    """
    if not specs:
        raise ScopeError("No scan targets were given.")
    networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
    total = 0
    for raw in specs:
        spec = (raw or "").strip()
        if not spec or len(spec) > 64 or not _ALLOWED_TARGET_CHARS.fullmatch(spec):
            raise ScopeError(
                f"Invalid target {raw!r}: only IP addresses or CIDR ranges are accepted "
                "(no hostnames, no command-line options)."
            )
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise ScopeError(f"Invalid target {raw!r}: {exc}") from exc
        for blocked in _ALWAYS_BLOCKED:
            if net.version == blocked.version and net.overlaps(blocked):
                raise ScopeError(f"Target {spec} overlaps a blocked range ({blocked}).")
        if not (net.is_private or net.is_loopback) and not allow_public:
            raise ScopeError(
                f"Target {spec} is not a private/loopback address. Scanning public addresses "
                "needs --allow-public and written permission from the owner."
            )
        if net not in networks:
            networks.append(net)
            total += net.num_addresses
        if total > max_hosts:
            raise ScopeError(
                f"Scope covers {total} addresses, above the --max-hosts limit of {max_hosts}. "
                "Narrow the range or raise the limit deliberately."
            )
    return [str(n.network_address) if n.num_addresses == 1 else str(n) for n in networks]


def in_scope(address: str, targets: Iterable[str]) -> bool:
    """True when `address` falls inside one of the (already validated) targets."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for spec in targets:
        net = ipaddress.ip_network(spec, strict=False)
        if ip.version == net.version and ip in net:
            return True
    return False


def clean_operator_name(name: Optional[str]) -> str:
    cleaned = sanitize_text(name or "", 80)
    if len(cleaned) < 2:
        raise ScopeError(
            "--authorized-by is required: give the name of the person who authorised this scan "
            "(it is written to the audit log)."
        )
    return cleaned


# --------------------------------------------------------------------------- XML


def safe_xml_fromstring(source: Union[bytes, str]) -> ET.Element:
    """Parse XML from an untrusted scanner, refusing DTDs and exotic encodings."""
    data = source.encode("utf-8") if isinstance(source, str) else source
    if len(data) > MAX_XML_BYTES:
        raise ParseError("XML input is larger than the 100 MB safety limit.")
    if b"\x00" in data[:8]:
        raise ParseError("Unsupported XML encoding (UTF-16/32); export as UTF-8.")
    if re.search(rb"<!\s*(DOCTYPE|ENTITY)", data, re.IGNORECASE):
        raise ParseError(
            "XML contains a DTD/entity declaration; refusing to parse (possible XXE or "
            "entity-expansion attack)."
        )
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ParseError(f"XML is not well-formed: {exc}") from exc


def load_xml_file(path: Union[str, Path]) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise ParseError(f"File not found: {p}")
    if p.stat().st_size > MAX_XML_BYTES:
        raise ParseError(f"{p} is larger than the 100 MB safety limit.")
    return p.read_bytes()


# --------------------------------------------------------------------------- files

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def secure_mkdir(path: Union[str, Path]) -> Path:
    """Create a directory only the current user can open. Refuses symlinks."""
    p = Path(path)
    if p.is_symlink():
        raise VulnPipeError(f"Refusing to use symlinked directory: {p}")
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(p, 0o700)
    return p


def write_private(path: Union[str, Path], data: Union[str, bytes]) -> Path:
    """Write a file with mode 0600, refusing to follow symlinks."""
    p = Path(path)
    if p.is_symlink():
        raise VulnPipeError(f"Refusing to write to symlink: {p}")
    payload = data.encode("utf-8") if isinstance(data, str) else data
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o600)
    except OSError as exc:
        raise VulnPipeError(f"Cannot safely write {p}: {exc.strerror}") from exc
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return p


# --------------------------------------------------------------------------- audit

_SECRET_KEYS = {
    "password", "passwd", "gvm_password", "vulnpipe_web_password",
    "secret", "token", "auth_token", "api_key", "apikey",
    "authorization", "credential", "credentials",
}


class AuditLog:
    """Append-only JSON-lines record of who scanned what, when, and how."""

    def __init__(self, path: Union[str, Path]):
        self.path = Path(path)

    def record(self, event: str, **fields) -> None:
        if self.path.is_symlink():
            raise VulnPipeError(f"Refusing to write audit log to symlink: {self.path}")
        safe = {k: v for k, v in fields.items() if k.lower().replace("-", "_") not in _SECRET_KEYS}
        entry = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "event": event, **safe}
        line = json.dumps(entry, default=str, ensure_ascii=True)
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


# --------------------------------------------------------------------------- processes


def run_command(argv: Sequence[str], timeout_s: int) -> subprocess.CompletedProcess:
    """Run an external tool: no shell, no stdin, minimal environment, hard timeout."""
    if not argv or not all(isinstance(a, str) and "\x00" not in a for a in argv):
        raise ScanError("Refusing to run a malformed command line.")
    exe = shutil.which(argv[0])
    if exe is None:
        raise ScanError(f"'{argv[0]}' is not installed or not on PATH.")
    env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C"}
    try:
        return subprocess.run(
            [exe, *argv[1:]],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            shell=False,
            stdin=subprocess.DEVNULL,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"{argv[0]} did not finish within {timeout_s} seconds and was stopped.") from exc
    except OSError as exc:
        raise ScanError(f"Could not run {argv[0]}: {exc.strerror}") from exc
