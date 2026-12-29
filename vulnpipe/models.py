"""Plain data containers shared by every module."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import List, Optional, Tuple


class Severity(IntEnum):
    """Severity bands, using the standard CVSS v3 qualitative ratings."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"Unknown severity {name!r}") from exc

    @property
    def label(self) -> str:
        return self.name.title()


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80] or "finding"


def clamp_score(value) -> float:
    """Convert anything to a CVSS-style 0.0-10.0 float. Garbage becomes 0.0."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(score) or math.isinf(score):
        return 0.0
    return round(min(10.0, max(0.0, score)), 1)


@dataclass
class Service:
    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    tunnel: str = ""  # "ssl" when the service is wrapped in TLS

    @property
    def banner(self) -> str:
        return f"{self.product} {self.version}".strip()


@dataclass
class Host:
    address: str
    hostname: str = ""
    os_guess: str = ""
    services: List[Service] = field(default_factory=list)


@dataclass
class Finding:
    """One weakness on one host/port, from one scanner."""

    source: str  # "nmap" or "openvas"
    host: str
    title: str
    cvss: float
    port: Optional[int] = None
    proto: str = "tcp"
    severity: Optional[Severity] = None
    key: str = ""  # identical weaknesses on different hosts share a key
    description: str = ""  # technical text, for the appendix
    solution: str = ""
    vector: str = ""
    cves: List[str] = field(default_factory=list)
    confidence: int = 100  # OpenVAS "quality of detection", 0-100
    what: str = ""  # plain-English: what we found
    risk: str = ""  # plain-English: why it matters
    fix: str = ""  # plain-English: what to do
    seen_by: List[str] = field(default_factory=list)  # other scanners that reported the same thing
    related: List[Tuple[str, str]] = field(default_factory=list)  # (title, fix) merged into this one

    def __post_init__(self) -> None:
        self.cvss = clamp_score(self.cvss)
        if self.severity is None:
            self.severity = Severity.from_cvss(self.cvss)
        if not self.key:
            self.key = slugify(self.title)
