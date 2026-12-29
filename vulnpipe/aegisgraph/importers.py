"""Multi-source normalizers: VulnPipe findings.json, Trivy JSON, and topology/IAM JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Union

from ..models import Severity, clamp_score, slugify
from ..safety import MAX_XML_BYTES, ParseError, sanitize_text

_MAX_JSON_BYTES = MAX_XML_BYTES  # reuse 100 MB safety ceiling


def load_json_safe(path: Union[str, Path]) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ParseError(f"JSON file not found: {p}")
    if p.stat().st_size > _MAX_JSON_BYTES:
        raise ParseError(f"JSON file {p} exceeds safety size limit.")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ParseError(f"Could not parse JSON {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"Expected JSON object in {p}.")
    return data


def _classify_action_type(title: str, source: str) -> str:
    t = title.lower()
    if source == "trivy":
        return "container_upgrade"
    if any(k in t for k in ("password", "unprotected", "authentication", "default")):
        return "auth_hardening"
    if any(k in t for k in ("telnet", "ftp", "cleartext", "back door")):
        return "disable_service"
    if any(k in t for k in ("reachable", "exposed", "rdp", "smb", "redis", "mysql")):
        return "firewall"
    return "patch"


def from_vulnpipe_report(rep: dict) -> dict:
    """Normalize a VulnPipe findings.json (schema v1) into AegisGraph ingest format."""
    if not isinstance(rep, dict) or "issues" not in rep:
        raise ParseError("Input does not look like a VulnPipe findings.json report.")

    hosts: Dict[str, dict] = {}
    for h in rep.get("hosts", []):
        addr = sanitize_text(h.get("address", ""), 64)
        if not addr:
            continue
        services = []
        for s in h.get("services", []):
            try:
                port = int(s.get("port"))
            except (TypeError, ValueError):
                continue
            services.append({
                "port": port,
                "proto": sanitize_text(s.get("proto", "tcp"), 10) or "tcp",
                "name": sanitize_text(s.get("name", ""), 60),
                "product": sanitize_text(s.get("product", ""), 120),
                "version": sanitize_text(s.get("version", ""), 60),
            })
        hosts[addr] = {
            "address": addr,
            "hostname": sanitize_text(h.get("hostname", ""), 120),
            "os_guess": sanitize_text(h.get("os_guess", ""), 120),
            "services": services,
        }

    findings: List[dict] = []
    for issue in rep.get("issues", []):
        title = sanitize_text(issue.get("title", "Unknown finding"), 200)
        cvss = clamp_score(issue.get("cvss", 0.0))
        severity = sanitize_text(issue.get("severity", ""), 20) or Severity.from_cvss(cvss).label
        cves = [sanitize_text(c, 32).upper() for c in issue.get("cves", []) if c]
        fix = sanitize_text(issue.get("what_to_do", ""), 600)
        sources = [sanitize_text(s, 30) for s in issue.get("sources", []) if s]
        action_type = _classify_action_type(title, "vulnpipe")
        affected = issue.get("affected") or []
        for a in affected:
            addr = sanitize_text(a.get("host", ""), 64)
            if not addr:
                continue
            hosts.setdefault(addr, {
                "address": addr,
                "hostname": sanitize_text(a.get("hostname", ""), 120),
                "os_guess": "",
                "services": [],
            })
            port = a.get("port")
            try:
                port_int = int(port) if port is not None else None
            except (TypeError, ValueError):
                port_int = None
            proto = sanitize_text(a.get("proto", "tcp"), 10) or "tcp"
            findings.append({
                "source": "vulnpipe",
                "scanners": sources,
                "host": addr,
                "hostname": sanitize_text(a.get("hostname", ""), 120) or hosts[addr]["hostname"],
                "port": port_int,
                "proto": proto,
                "title": title,
                "key": slugify(title),
                "severity": severity,
                "cvss": cvss,
                "cves": cves,
                "confidence": int(issue.get("confidence", 90)),
                "fix": fix,
                "action_type": action_type,
                "issue_id": sanitize_text(issue.get("id", ""), 32),
            })

    return {
        "source": "vulnpipe",
        "business": sanitize_text(rep.get("meta", {}).get("business", "Your business"), 120),
        "scope": [sanitize_text(x, 64) for x in rep.get("meta", {}).get("scope", [])],
        "hosts": hosts,
        "findings": findings,
    }


def from_trivy_json(data: dict) -> dict:
    """Normalize a Trivy container/image/filesystem JSON report."""
    if not isinstance(data, dict):
        raise ParseError("Trivy report must be a JSON object.")

    artifact = sanitize_text(data.get("ArtifactName", "unknown-image"), 180)
    containers: Dict[str, dict] = {}
    findings: List[dict] = []

    for result in data.get("Results", []) or []:
        target = sanitize_text(result.get("Target", artifact), 180)
        image_key = slugify(artifact)
        containers.setdefault(image_key, {
            "id": image_key,
            "image": artifact,
            "target": target,
            "class": sanitize_text(result.get("Class", "os-pkgs"), 40),
        })
        for vuln in result.get("Vulnerabilities", []) or []:
            cve_id = sanitize_text(vuln.get("VulnerabilityID", ""), 40).upper()
            pkg = sanitize_text(vuln.get("PkgName", "package"), 100)
            installed = sanitize_text(vuln.get("InstalledVersion", ""), 60)
            fixed = sanitize_text(vuln.get("FixedVersion", ""), 60)
            sev_raw = sanitize_text(vuln.get("Severity", "MEDIUM"), 20).title()
            cvss = 0.0
            cvss_map = vuln.get("CVSS") or {}
            if isinstance(cvss_map, dict):
                for vendor_info in cvss_map.values():
                    if isinstance(vendor_info, dict) and vendor_info.get("V3Score") is not None:
                        cvss = max(cvss, clamp_score(vendor_info.get("V3Score")))
            if cvss == 0.0:
                fallback = {"Critical": 9.5, "High": 7.8, "Medium": 5.3, "Low": 2.6}
                cvss = fallback.get(sev_raw, 4.0)
            title = sanitize_text(
                vuln.get("Title") or f"{cve_id} in {pkg} ({installed})",
                200,
            )
            fix = (
                f"Upgrade {pkg} from {installed or 'current'} to {fixed} and rebuild {artifact}."
                if fixed
                else f"Mitigate or remove {pkg} from {artifact}; monitor vendor advisory for {cve_id}."
            )
            findings.append({
                "source": "trivy",
                "container_id": image_key,
                "image": artifact,
                "package": pkg,
                "installed_version": installed,
                "fixed_version": fixed,
                "title": title,
                "key": slugify(f"trivy-{cve_id or title}-{pkg}"),
                "severity": sev_raw if sev_raw in {"Critical", "High", "Medium", "Low", "Info"} else Severity.from_cvss(cvss).label,
                "cvss": cvss,
                "cves": [cve_id] if cve_id.startswith("CVE-") else [],
                "fix": fix,
                "action_type": "container_upgrade",
            })

    return {
        "source": "trivy",
        "containers": containers,
        "findings": findings,
    }


def from_topology_json(data: dict) -> dict:
    """Normalize topology, reachability, IAM role, container binding, and crown-jewel definitions."""
    if not isinstance(data, dict):
        raise ParseError("Topology config must be a JSON object.")

    return {
        "name": sanitize_text(data.get("name", "Enterprise Lab"), 120),
        "entry_nodes": [sanitize_text(x, 120) for x in data.get("entry_nodes", ["internet"]) if x],
        "host_exposure": list(data.get("host_exposure", [])),
        "lateral_links": list(data.get("lateral_links", [])),
        "containers": list(data.get("containers", [])),
        "iam_roles": list(data.get("iam_roles", [])),
        "crown_jewels": list(data.get("crown_jewels", [])),
        "host_criticality": {
            sanitize_text(k, 64): float(v)
            for k, v in (data.get("host_criticality") or {}).items()
        },
        "lab_state": dict(data.get("lab_state") or {}),
    }
