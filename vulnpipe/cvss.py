"""CVSS base-score calculator (v3.0 / v3.1 and legacy v2).

Why this exists: some scanner results carry only a vector string such as
"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" and no number. We compute the
score ourselves from the published formulas, and validate the vector strictly
so malformed input can never silently become a "0.0".
"""

from __future__ import annotations

import math
from decimal import ROUND_HALF_UP, Decimal
from typing import Dict

_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": None, "L": None, "H": None},  # value depends on Scope; see below
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": None, "C": None},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}

_V2 = {
    "AV": {"L": 0.395, "A": 0.646, "N": 1.0},
    "AC": {"H": 0.35, "M": 0.61, "L": 0.71},
    "Au": {"M": 0.45, "S": 0.56, "N": 0.704},
    "C": {"N": 0.0, "P": 0.275, "C": 0.660},
    "I": {"N": 0.0, "P": 0.275, "C": 0.660},
    "A": {"N": 0.0, "P": 0.275, "C": 0.660},
}


def _roundup(value: float) -> float:
    """CVSS v3.1 'Roundup': smallest number, to 1 decimal, >= value (float-safe)."""
    as_int = int(round(value * 100000))
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def _parse_metrics(vector: str, allowed: Dict[str, Dict[str, object]]) -> Dict[str, str]:
    metrics: Dict[str, str] = {}
    for part in vector.split("/"):
        if ":" not in part:
            raise ValueError(f"Malformed CVSS component {part!r}")
        name, value = part.split(":", 1)
        if name in metrics:
            raise ValueError(f"Duplicate CVSS metric {name!r}")
        if name not in allowed or value not in allowed[name]:
            raise ValueError(f"Invalid CVSS metric {name}:{value}")
        metrics[name] = value
    missing = set(allowed) - set(metrics)
    if missing:
        raise ValueError(f"Missing CVSS metrics: {', '.join(sorted(missing))}")
    return metrics


def score_v3(vector: str) -> float:
    body = vector
    if vector.startswith("CVSS:"):
        prefix, _, body = vector.partition("/")
        if prefix not in ("CVSS:3.0", "CVSS:3.1"):
            raise ValueError(f"Unsupported CVSS version {prefix!r}")
    m = _parse_metrics(body, _V3)
    changed = m["S"] == "C"
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    iss = 1 - (1 - _V3["C"][m["C"]]) * (1 - _V3["I"][m["I"]]) * (1 - _V3["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploit = 8.22 * _V3["AV"][m["AV"]] * _V3["AC"][m["AC"]] * pr * _V3["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploit), 10))
    return _roundup(min(impact + exploit, 10))


def score_v2(vector: str) -> float:
    m = _parse_metrics(vector, _V2)
    impact = 10.41 * (1 - (1 - _V2["C"][m["C"]]) * (1 - _V2["I"][m["I"]]) * (1 - _V2["A"][m["A"]]))
    exploit = 20 * _V2["AV"][m["AV"]] * _V2["AC"][m["AC"]] * _V2["Au"][m["Au"]]
    f_impact = 0 if impact == 0 else 1.176
    raw = ((0.6 * impact) + (0.4 * exploit) - 1.5) * f_impact
    return float(Decimal(str(raw)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def base_score(vector: str) -> float:
    """Score a v3.x or v2 vector. Raises ValueError for anything malformed."""
    if not isinstance(vector, str) or not vector.strip() or len(vector) > 200:
        raise ValueError("Empty or oversized CVSS vector")
    vector = vector.strip()
    if vector.startswith("CVSS:3") or "PR:" in vector:
        return score_v3(vector)
    if "Au:" in vector:
        return score_v2(vector)
    raise ValueError("Unrecognised CVSS vector format")
