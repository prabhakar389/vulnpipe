"""Merge findings from every scanner, rank them, grade the network, build the report data."""

from __future__ import annotations

import datetime as dt
import ipaddress
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__
from .knowledge import enrich, topic_of
from .models import Finding, Host, Severity

URGENCY = {
    Severity.CRITICAL: "Immediately (within 24-48 hours)",
    Severity.HIGH: "Within 1 week",
    Severity.MEDIUM: "Within 30 days",
    Severity.LOW: "At your next maintenance window",
    Severity.INFO: "No action needed - for your awareness",
}
_WEIGHT = {Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}
_GRADE_TEXT = {
    "A": "Excellent. We found no meaningful weaknesses.",
    "B": "Good. There are a few minor items worth tidying up.",
    "C": "Fair. Several issues deserve attention soon.",
    "D": "Poor. There are serious problems that need prompt action.",
    "F": "Critical. Attackers could very likely break in. Act now.",
}
_GRADE_ORDER = "ABCDF"

LIMITATIONS = [
    "A scan is a snapshot. New weaknesses are discovered every week, so this should be repeated regularly (at least monthly).",
    "Only the devices and network ranges listed under 'Scope' were checked. Cloud services, websites hosted elsewhere, Wi-Fi security and staff behaviour (such as phishing) were not tested.",
    "Some findings are based on version information a device reports about itself. Operating-system vendors sometimes fix problems without changing that version number, so items marked 'likely' should be verified by your IT provider.",
    "Devices that were switched off, or that block scanning, will not appear in this report.",
    "This is an automated assessment, not a penetration test or a guarantee of security.",
]

GLOSSARY = [
    ("Port", "A numbered 'door' on a device through which a particular service (web, email, file sharing) is offered."),
    ("Patch / update", "A fix released by the maker of software to close a security hole."),
    ("CVE", "A public ID (like CVE-2017-0144) given to a known security flaw, so everyone can refer to the same one."),
    ("CVSS", "A 0-10 score for how serious a flaw is. 9-10 Critical, 7-8.9 High, 4-6.9 Medium, 0.1-3.9 Low."),
    ("Firewall", "A filter that decides which devices may talk to which services on your network."),
    ("VPN", "An encrypted tunnel that lets staff reach internal systems safely from outside."),
    ("End of life", "Software that its maker no longer provides security fixes for."),
]


def _ip_key(addr: str):
    try:
        ip = ipaddress.ip_address(addr)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)


@dataclass
class Issue:
    id: str
    key: str
    title: str
    severity: Severity
    cvss: float
    what: str
    risk: str
    fix: str
    urgency: str
    affected: List[Tuple[str, Optional[int], str]]  # (host, port, proto)
    cves: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    technical: str = ""
    vector: str = ""
    confidence: int = 100
    related: List[Tuple[str, str]] = field(default_factory=list)

    def to_dict(self, hostnames: Dict[str, str]) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.label,
            "cvss": self.cvss,
            "urgency": self.urgency,
            "what_we_found": self.what,
            "why_it_matters": self.risk,
            "what_to_do": self.fix,
            "affected": [
                {"host": h, "hostname": hostnames.get(h, ""), "port": p, "proto": pr} for h, p, pr in self.affected
            ],
            "cves": self.cves,
            "sources": self.sources,
            "technical_details": self.technical,
            "cvss_vector": self.vector,
            "confidence": self.confidence,
            "likely_only": self.confidence < 80,
            "related_findings": [{"title": t, "what_to_do": f} for t, f in self.related],
        }


def _merge_same_service(fs: List[Finding]) -> Finding:
    """Several findings about the same service on the same host/port (e.g. Nmap says
    'Redis is exposed', OpenVAS says 'Redis has no password') become ONE finding.
    The most severe one wins; nothing is lost, the others are kept as 'related'."""
    win = max(fs, key=lambda f: (f.cvss, f.confidence, f.source == "openvas"))
    seen = {win.source, *win.seen_by}
    for f in fs:
        if f is win:
            continue
        seen.add(f.source)
        win.cves = sorted(set(win.cves) | set(f.cves))
        win.confidence = max(win.confidence, f.confidence)
        if f.key != win.key and (f.title, f.fix) not in win.related:
            win.related.append((f.title, f.fix))
    win.seen_by = sorted(seen - {win.source})
    return win


def group_issues(findings: Iterable[Finding]) -> List[Issue]:
    """Merge duplicates, group the same weakness across hosts, then rank.

    Ranking: severity band first; inside a band, problems we CONFIRMED (confidence >= 90)
    come before ones inferred from a version banner; then by CVSS score; then by how
    many devices are affected."""
    per_service: Dict[tuple, List[Finding]] = {}
    for f in findings:
        enrich(f)
        per_service.setdefault((f.host, f.port, f.proto, topic_of(f) or f.key), []).append(f)
    merged = [_merge_same_service(fs) for fs in per_service.values()]

    groups: Dict[str, List[Finding]] = {}
    for f in merged:
        groups.setdefault(f.key, []).append(f)

    issues: List[Issue] = []
    for key, fs in groups.items():
        top = max(fs, key=lambda f: (f.cvss, f.confidence))
        affected = sorted({(f.host, f.port, f.proto) for f in fs}, key=lambda t: (_ip_key(t[0]), t[1] or 0))
        issues.append(
            Issue(
                id="", key=key, title=top.title, severity=top.severity, cvss=top.cvss,
                what=top.what, risk=top.risk, fix=top.fix, urgency=URGENCY[top.severity],
                affected=affected, cves=sorted({c for f in fs for c in f.cves}),
                sources=sorted({f.source for f in fs} | {s for f in fs for s in f.seen_by}),
                technical=top.description, vector=top.vector,
                confidence=min(f.confidence for f in fs), related=list(top.related),
            )
        )
    issues.sort(key=lambda i: (-int(i.severity), -int(i.confidence >= 90), -i.cvss, -len(i.affected), i.title.lower()))
    for n, issue in enumerate(issues, 1):
        issue.id = f"F-{n:03d}"
    return issues


def grade(issues: Sequence[Issue], *, complete: bool = True) -> Tuple[str, str]:
    points = sum(_WEIGHT[i.severity] * min(len(i.affected), 3) for i in issues)
    criticals = sum(1 for i in issues if i.severity == Severity.CRITICAL)
    letter = "A" if points < 5 else "B" if points < 15 else "C" if points < 35 else "D" if points < 70 else "F"
    if criticals >= 2:
        letter = "F"
    elif criticals == 1 and letter in "ABC":
        letter = "D"
    if not complete and letter == "A":
        letter = "B"  # never award a top grade to a partial scan
    text = _GRADE_TEXT[letter]
    if not complete:
        text += " (Provisional: part of the scan did not complete.)"
    return letter, text


def build_report(
    hosts: Sequence[Host],
    findings: Sequence[Finding],
    *,
    business: str = "Your business",
    scope: Sequence[str] = (),
    profile: str = "",
    authorized_by: str = "",
    notes: Sequence[str] = (),
    nmap_ran: bool = False,
    openvas_ran: bool = False,
    hostnames: Optional[Dict[str, str]] = None,
    generated_at: Optional[dt.datetime] = None,
) -> dict:
    names = dict(hostnames or {})
    for h in hosts:
        if h.hostname:
            names.setdefault(h.address, h.hostname)
    issues = group_issues(findings)
    complete = not notes and (nmap_ran or openvas_ran)
    letter, grade_text = grade(issues, complete=complete)

    counts = {s.label: 0 for s in sorted(Severity, reverse=True)}
    for i in issues:
        counts[i.severity.label] += 1

    host_map: Dict[str, Host] = {h.address: h for h in hosts}
    for i in issues:
        for addr, _, _ in i.affected:
            host_map.setdefault(addr, Host(address=addr, hostname=names.get(addr, "")))

    host_rows = []
    for addr in sorted(host_map, key=_ip_key):
        h = host_map[addr]
        mine = [i for i in issues if any(a[0] == addr for a in i.affected)]
        worst = max((i.severity for i in mine), default=None)
        host_rows.append(
            {
                "address": addr,
                "hostname": names.get(addr, ""),
                "os_guess": h.os_guess,
                "services": [
                    {"port": s.port, "proto": s.proto, "name": s.name, "product": s.product, "version": s.version}
                    for s in h.services
                ],
                "issue_ids": [i.id for i in mine],
                "worst": worst.label if worst is not None else "None",
            }
        )

    urgent = [i for i in issues if i.severity >= Severity.HIGH]
    priorities = [i for i in issues if i.severity >= Severity.MEDIUM][:5]
    now = generated_at or dt.datetime.now(dt.timezone.utc)
    return {
        "schema_version": 1,
        "meta": {
            "business": business,
            "generated_at": now.isoformat(timespec="seconds"),
            "tool_version": __version__,
            "scope": list(scope),
            "profile": profile,
            "authorized_by": authorized_by,
            "nmap_ran": nmap_ran,
            "openvas_ran": openvas_ran,
            "notes": list(notes),
            "complete": complete,
        },
        "summary": {
            "grade": letter,
            "grade_text": grade_text,
            "counts": counts,
            "total_issues": len(issues),
            "urgent_issues": len(urgent),
            "devices_found": len(host_rows),
            "devices_with_issues": sum(1 for r in host_rows if r["issue_ids"]),
        },
        "priorities": [i.id for i in priorities],
        "issues": [i.to_dict(names) for i in issues],
        "hosts": host_rows,
        "limitations": LIMITATIONS,
        "glossary": [{"term": t, "meaning": m} for t, m in GLOSSARY],
    }


def _flatten_findings(rep: dict) -> Dict[tuple, dict]:
    """Index every (title, host, port, proto) finding occurrence for exact diffing."""
    index: Dict[tuple, dict] = {}
    for issue in rep.get("issues", []):
        title = str(issue.get("title", "")).strip()
        title_key = title.lower()
        affected = issue.get("affected") or [{"host": "", "hostname": "", "port": None, "proto": "tcp"}]
        for a in affected:
            host = str(a.get("host", ""))
            port = a.get("port")
            proto = str(a.get("proto") or "tcp")
            fp = (title_key, host, port, proto)
            entry = {
                "title": title,
                "severity": str(issue.get("severity", "Info")),
                "cvss": float(issue.get("cvss", 0.0)),
                "host": host,
                "hostname": str(a.get("hostname", "")),
                "port": port,
                "proto": proto,
                "cves": list(issue.get("cves", [])),
                "sources": list(issue.get("sources", [])),
                "what_to_do": str(issue.get("what_to_do", "")),
            }
            prev = index.get(fp)
            if prev is None or entry["cvss"] > prev["cvss"]:
                index[fp] = entry
    return index


def _finding_sort_key(item: dict):
    sev = Severity.from_name(item["severity"]) if item.get("severity") else Severity.INFO
    return (-int(sev), -float(item.get("cvss", 0.0)), _ip_key(item.get("host", "")), item.get("port") or 0, item.get("title", "").lower())


def diff_reports(baseline: dict, current: dict) -> dict:
    """Compare two VulnPipe report dicts (findings.json schema v1).

    Matches findings per (title, host, port, proto) so partial fixes on a
    multi-host issue are reported accurately instead of hiding regressions.
    """
    base_idx = _flatten_findings(baseline)
    curr_idx = _flatten_findings(current)
    base_keys = set(base_idx)
    curr_keys = set(curr_idx)

    new_findings = sorted((curr_idx[k] for k in curr_keys - base_keys), key=_finding_sort_key)
    resolved_findings = sorted((base_idx[k] for k in base_keys - curr_keys), key=_finding_sort_key)

    unchanged_findings: List[dict] = []
    severity_changes: List[dict] = []
    for k in base_keys & curr_keys:
        b, c = base_idx[k], curr_idx[k]
        if b["severity"] != c["severity"] or b["cvss"] != c["cvss"]:
            severity_changes.append({
                "title": c["title"],
                "host": c["host"],
                "hostname": c["hostname"],
                "port": c["port"],
                "proto": c["proto"],
                "severity_before": b["severity"],
                "severity_after": c["severity"],
                "cvss_before": b["cvss"],
                "cvss_after": c["cvss"],
            })
        else:
            unchanged_findings.append(c)

    unchanged_findings.sort(key=_finding_sort_key)
    severity_changes.sort(key=lambda x: (_ip_key(x["host"]), x["port"] or 0, x["title"].lower()))

    base_hosts = {str(h.get("address", "")) for h in baseline.get("hosts", []) if h.get("address")}
    curr_hosts = {str(h.get("address", "")) for h in current.get("hosts", []) if h.get("address")}

    base_counts = baseline.get("summary", {}).get("counts", {})
    curr_counts = current.get("summary", {}).get("counts", {})
    sev_names = [s.label for s in sorted(Severity, reverse=True)]
    delta_counts = {s: int(curr_counts.get(s, 0)) - int(base_counts.get(s, 0)) for s in sev_names}

    grade_before = str(baseline.get("summary", {}).get("grade", "?"))
    grade_after = str(current.get("summary", {}).get("grade", "?"))
    before_rank = _GRADE_ORDER.find(grade_before)
    after_rank = _GRADE_ORDER.find(grade_after)
    if before_rank == -1 or after_rank == -1 or before_rank == after_rank:
        trend = "unchanged"
    elif after_rank < before_rank:
        trend = "improved"
    else:
        trend = "worsened"

    return {
        "schema_version": 1,
        "baseline_generated_at": str(baseline.get("meta", {}).get("generated_at", "")),
        "current_generated_at": str(current.get("meta", {}).get("generated_at", "")),
        "baseline_business": str(baseline.get("meta", {}).get("business", "")),
        "current_business": str(current.get("meta", {}).get("business", "")),
        "grade_before": grade_before,
        "grade_after": grade_after,
        "trend": trend,
        "counts_before": {s: int(base_counts.get(s, 0)) for s in sev_names},
        "counts_after": {s: int(curr_counts.get(s, 0)) for s in sev_names},
        "delta_counts": delta_counts,
        "new_hosts": sorted(curr_hosts - base_hosts, key=_ip_key),
        "removed_hosts": sorted(base_hosts - curr_hosts, key=_ip_key),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "severity_changes": severity_changes,
        "unchanged_findings": unchanged_findings,
        "summary": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "severity_changed": len(severity_changes),
            "unchanged": len(unchanged_findings),
            "new_hosts": len(curr_hosts - base_hosts),
            "removed_hosts": len(base_hosts - curr_hosts),
        },
    }
