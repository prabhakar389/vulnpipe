"""Threat intelligence enrichment: CISA KEV + EPSS + asset-criticality scoring.

Defaults to a deterministic offline snapshot for reproducible air-gapped runs.
Optional live refresh uses HTTPS-only official feeds with strict timeouts and size caps.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

from ..models import clamp_score
from ..safety import ParseError

DEFAULT_INTEL_PATH = Path(__file__).resolve().parent.parent.parent / "samples" / "aegisgraph" / "threat_intel.json"
_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EPSS_URL = "https://api.first.org/data/v1/epss?cve="
_MAX_FEED_BYTES = 20 * 1024 * 1024


@dataclass
class CveIntel:
    cve: str
    epss: float = 0.0
    epss_percentile: float = 0.0
    kev: bool = False
    kev_ransomware: bool = False
    kev_date_added: str = ""
    source: str = "offline"

    def to_dict(self) -> dict:
        return {
            "cve": self.cve,
            "epss": round(float(self.epss), 4),
            "epss_percentile": round(float(self.epss_percentile), 4),
            "kev": self.kev,
            "kev_ransomware": self.kev_ransomware,
            "kev_date_added": self.kev_date_added,
            "source": self.source,
        }


class ThreatIntelStore:
    """In-memory index of KEV and EPSS intelligence keyed by uppercase CVE ID."""

    def __init__(self, entries: Optional[Dict[str, CveIntel]] = None, feed_version: str = "offline"):
        self.entries: Dict[str, CveIntel] = {k.upper(): v for k, v in (entries or {}).items()}
        self.feed_version = feed_version

    @classmethod
    def from_file(cls, path: Optional[Union[str, Path]] = None) -> "ThreatIntelStore":
        target = Path(path) if path else DEFAULT_INTEL_PATH
        if not target.is_file():
            return cls(feed_version="empty")
        if target.stat().st_size > _MAX_FEED_BYTES:
            raise ParseError(f"Threat intel file {target} exceeds 20 MB limit.")
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ParseError(f"Could not parse threat intel file {target}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ParseError("Threat intel JSON must be an object.")
        entries: Dict[str, CveIntel] = {}
        for cve_id, meta in (raw.get("cves") or {}).items():
            if not isinstance(meta, dict):
                continue
            cid = str(cve_id).upper().strip()
            epss = min(1.0, max(0.0, float(meta.get("epss", 0.0))))
            pct = min(1.0, max(0.0, float(meta.get("epss_percentile", 0.0))))
            entries[cid] = CveIntel(
                cve=cid,
                epss=epss,
                epss_percentile=pct,
                kev=bool(meta.get("kev", False)),
                kev_ransomware=bool(meta.get("kev_ransomware", False)),
                kev_date_added=str(meta.get("kev_date_added", "")),
                source=str(meta.get("source", "offline")),
            )
        return cls(entries=entries, feed_version=str(raw.get("updated_at", "offline")))

    def lookup(self, cve: str) -> Optional[CveIntel]:
        return self.entries.get(str(cve).upper().strip())

    def summarize_cves(self, cves: Iterable[str]) -> Tuple[float, bool, bool, List[dict]]:
        max_epss = 0.0
        any_kev = False
        any_rw = False
        details: List[dict] = []
        for cve in sorted({str(c).upper().strip() for c in cves if c}):
            hit = self.lookup(cve)
            if hit:
                max_epss = max(max_epss, hit.epss)
                any_kev = any_kev or hit.kev
                any_rw = any_rw or hit.kev_ransomware
                details.append(hit.to_dict())
        return max_epss, any_kev, any_rw, details

    def refresh_live(self, cves: Iterable[str], timeout_s: int = 10) -> int:
        """Optionally pull live EPSS + CISA KEV status for a CVE batch (HTTPS only).

        Returns count of CVEs enriched. Network failures raise URLError/OSError.
        """
        batch = sorted({str(c).upper().strip() for c in cves if str(c).upper().startswith("CVE-")})[:100]
        if not batch:
            return 0
        updated = 0

        # 1. CISA KEV
        req = urllib.request.Request(_KEV_URL, headers={"User-Agent": "AegisGraph/0.1"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # nosec B310
            data = json.loads(resp.read(_MAX_FEED_BYTES).decode("utf-8"))
        kev_map = {
            str(v.get("cveID", "")).upper(): v
            for v in data.get("vulnerabilities", [])
            if isinstance(v, dict)
        }
        for cid in batch:
            if cid in kev_map:
                kv = kev_map[cid]
                cur = self.entries.get(cid) or CveIntel(cve=cid)
                cur.kev = True
                cur.kev_ransomware = str(kv.get("knownRansomwareCampaignUse", "")).lower() == "known"
                cur.kev_date_added = str(kv.get("dateAdded", ""))
                cur.source = "live"
                self.entries[cid] = cur
                updated += 1

        # 2. FIRST EPSS
        epss_url = _EPSS_URL + ",".join(batch)
        req2 = urllib.request.Request(epss_url, headers={"User-Agent": "AegisGraph/0.1"})
        with urllib.request.urlopen(req2, timeout=timeout_s) as resp2:  # nosec B310
            epss_data = json.loads(resp2.read(_MAX_FEED_BYTES).decode("utf-8"))
        for row in epss_data.get("data", []):
            cid = str(row.get("cve", "")).upper()
            if not cid:
                continue
            cur = self.entries.get(cid) or CveIntel(cve=cid)
            cur.epss = min(1.0, max(0.0, float(row.get("epss", 0.0))))
            cur.epss_percentile = min(1.0, max(0.0, float(row.get("percentile", 0.0))))
            cur.source = "live"
            self.entries[cid] = cur
            updated += 1

        self.feed_version = "live"
        return updated


def compute_composite_risk(
    *,
    cvss: float,
    epss: float = 0.0,
    kev: bool = False,
    reachable: bool = False,
    criticality: float = 1.0,
) -> float:
    """Compute a 0-100 risk priority score combining technical severity and real-world exposure.

    An isolated CVSS 9.8 scores lower than an internet-reachable KEV/high-EPSS CVSS 7.5.
    """
    cvss_norm = clamp_score(cvss) / 10.0  # 0..1
    epss_norm = min(1.0, max(0.0, float(epss)))
    kev_boost = 0.25 if kev else 0.0
    reach_mult = 1.0 if reachable else 0.35
    crit_mult = min(1.25, max(0.6, float(criticality)))
    raw = (0.45 * cvss_norm + 0.30 * epss_norm + kev_boost) * reach_mult * crit_mult
    return round(min(100.0, max(0.0, raw * 100.0)), 2)


def enrich_graph_intel(graph, intel: ThreatIntelStore) -> dict:
    """Enrich every FINDING node and RemediationAction on an AttackGraph with KEV/EPSS."""
    kev_hits = 0
    enriched_count = 0
    reachable_nodes = graph.reachable_from_entry()

    for node in graph.nodes.values():
        if node.node_type.value != "finding":
            continue
        cves = node.properties.get("cves") or []
        max_epss, any_kev, any_rw, details = intel.summarize_cves(cves)
        # Heuristic floor for classic unauthenticated/cleartext exposure findings without CVE IDs
        title_low = str(node.label).lower()
        if max_epss == 0.0 and any(k in title_low for k in ("unprotected by password", "weak password", "telnet", "back door")):
            max_epss = 0.62
        cvss = clamp_score(node.properties.get("cvss", 0.0))
        host_node = node.properties.get("host_node_id", "")
        is_reachable = (node.id in reachable_nodes) or (host_node in reachable_nodes)
        crit = float(node.properties.get("criticality", 1.0))

        composite = compute_composite_risk(
            cvss=cvss,
            epss=max_epss,
            kev=any_kev,
            reachable=is_reachable,
            criticality=crit,
        )
        node.properties.update({
            "epss": round(max_epss, 4),
            "kev": any_kev,
            "kev_ransomware": any_rw,
            "intel_details": details,
            "reachable": is_reachable,
            "composite_risk": composite,
        })
        if any_kev:
            kev_hits += 1
        enriched_count += 1

    # Sync back to remediation actions
    for rem in graph.remediations.values():
        max_epss, any_kev, _, _ = intel.summarize_cves(rem.cves)
        title_low = rem.title.lower()
        if max_epss == 0.0 and any(k in title_low for k in ("unprotected by password", "weak password", "telnet", "back door")):
            max_epss = 0.62
        rem.epss = max(rem.epss, max_epss)
        rem.kev = rem.kev or any_kev

    # Update edge traversal weights using enriched finding likelihood
    for edge in graph.edges:
        if edge.remediation_id and edge.remediation_id in graph.remediations:
            rem = graph.remediations[edge.remediation_id]
            cvss_p = max(0.15, clamp_score(rem.cvss) / 10.0)
            epss_p = min(1.0, max(0.0, rem.epss))
            kev_bonus = 0.25 if rem.kev else 0.0
            edge.weight = round(min(0.99, max(0.10, 0.45 * cvss_p + 0.35 * epss_p + kev_bonus)), 4)

    return {
        "feed_version": intel.feed_version,
        "findings_enriched": enriched_count,
        "kev_findings": kev_hits,
    }
