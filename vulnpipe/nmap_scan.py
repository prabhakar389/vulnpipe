"""Nmap: build a safe command line, run it, parse the XML result."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple, Union

from .models import Finding, Host, Service
from .safety import (
    AuditLog,
    ParseError,
    ScanError,
    run_command,
    safe_xml_fromstring,
    sanitize_text,
)

# Profiles are deliberately gentle: small-business networks contain printers,
# cameras and old routers that can fall over when hammered.
PROFILES = {
    "quick": ["-F", "-sV", "--version-light"],
    "standard": ["--top-ports", "1000", "-sV", "--version-light"],
    "full": ["-p-", "-sV", "--version-light"],
    # "vuln and safe" = only NSE scripts that are both vulnerability checks and
    # non-intrusive. Never the full "vuln" category (some of those can crash services).
    "vuln": ["--top-ports", "1000", "-sV", "--version-light", "--script", "vuln and safe"],
}

_HOST_TIMEOUT_RE = re.compile(r"\d{1,4}[smh]")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_STATE_RE = re.compile(r"State:\s*(LIKELY VULNERABLE|VULNERABLE)")
_RISK_SCORES = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}


@dataclass
class NmapResult:
    hosts: List[Host] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)  # from NSE vuln scripts
    command: str = ""


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def build_command(
    targets: Sequence[str],
    xml_path: Union[str, Path],
    *,
    profile: str = "standard",
    max_rate: int = 300,
    no_ping: bool = False,
    os_detect: bool = False,
    host_timeout: str = "15m",
    is_root: Optional[bool] = None,
) -> List[str]:
    if profile not in PROFILES:
        raise ScanError(f"Unknown profile {profile!r}. Choose from: {', '.join(PROFILES)}")
    if not isinstance(max_rate, int) or not 1 <= max_rate <= 5000:
        raise ScanError("--max-rate must be between 1 and 5000 packets per second.")
    if not _HOST_TIMEOUT_RE.fullmatch(host_timeout):
        raise ScanError("--host-timeout must look like 90s, 15m or 2h.")
    root = _is_root() if is_root is None else is_root
    argv = [
        "nmap",
        "-oX", str(xml_path),
        "-T3",
        "--max-rate", str(max_rate),  # polite: don't flood fragile devices
        "--max-retries", "2",
        "--host-timeout", host_timeout,
        "--open",
        "-sS" if root else "-sT",  # SYN scan needs root; connect scan does not
        *PROFILES[profile],
    ]
    if no_ping:
        argv.append("-Pn")
    if os_detect and root:
        argv.append("-O")
    argv.append("--")  # nothing after this can be read as an option
    argv.extend(targets)
    return argv


def run_nmap(
    targets: Sequence[str],
    raw_dir: Union[str, Path],
    *,
    profile: str = "standard",
    timeout_s: int = 3600,
    max_rate: int = 300,
    no_ping: bool = False,
    os_detect: bool = False,
    host_timeout: str = "15m",
    audit: Optional[AuditLog] = None,
    runner: Callable = run_command,
) -> Tuple[NmapResult, bytes]:
    xml_path = Path(raw_dir) / "nmap.xml"
    argv = build_command(
        targets, xml_path, profile=profile, max_rate=max_rate, no_ping=no_ping,
        os_detect=os_detect, host_timeout=host_timeout,
    )
    if audit:
        audit.record("nmap_start", argv=argv)
    proc = runner(argv, timeout_s)
    if proc.returncode != 0:
        raise ScanError(f"nmap exited with code {proc.returncode}: {sanitize_text(proc.stderr, 400)}")
    if not xml_path.is_file():
        raise ScanError("nmap finished but produced no XML output.")
    os.chmod(xml_path, 0o600)
    data = xml_path.read_bytes()
    result = parse_nmap_xml(data)
    result.command = " ".join(argv)
    if audit:
        audit.record("nmap_done", hosts_up=len(result.hosts))
    return result, data


def parse_nmap_xml(source: Union[bytes, str]) -> NmapResult:
    root = safe_xml_fromstring(source)
    if root.tag != "nmaprun":
        raise ParseError("This does not look like an Nmap XML file (root element is not <nmaprun>).")
    result = NmapResult()
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                address = a.get("addr", "")
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            continue  # no usable IP: skip rather than trust it
        host = Host(
            address=address,
            hostname=sanitize_text(_first_attr(h, "hostnames/hostname", "name"), 120),
            os_guess=sanitize_text(_first_attr(h, "os/osmatch", "name"), 120),
        )
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portnum = int(p.get("portid", ""))
            except ValueError:
                continue
            if not 0 < portnum < 65536:
                continue
            proto = p.get("protocol", "tcp") if p.get("protocol") in ("tcp", "udp", "sctp") else "tcp"
            svc_el = p.find("service")
            svc = Service(
                port=portnum,
                proto=proto,
                name=sanitize_text(svc_el.get("name", "") if svc_el is not None else "", 60).lower(),
                product=sanitize_text(svc_el.get("product", "") if svc_el is not None else "", 120),
                version=sanitize_text(svc_el.get("version", "") if svc_el is not None else "", 60),
                tunnel=sanitize_text(svc_el.get("tunnel", "") if svc_el is not None else "", 10).lower(),
            )
            host.services.append(svc)
            for script in p.findall("script"):
                finding = _script_finding(address, svc, script.get("id", ""), script.get("output", ""))
                if finding:
                    result.findings.append(finding)
        result.hosts.append(host)
    return result


def _first_attr(el, path: str, attr: str) -> str:
    found = el.find(path)
    return found.get(attr, "") if found is not None else ""


def _script_finding(address: str, svc: Service, script_id: str, output: str) -> Optional[Finding]:
    """Turn an NSE 'vuln' script result into a Finding (only when it says VULNERABLE)."""
    state = _STATE_RE.search(output or "")
    if not state:
        return None
    script_id = sanitize_text(script_id, 60)
    lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
    title = sanitize_text(lines[0], 140) if lines else script_id
    if title.lower().startswith("state:") or len(title) < 4:
        title = f"Nmap check '{script_id}' reports a weakness"
    risk = re.search(r"Risk factor:\s*(\w+)", output or "", re.IGNORECASE)
    cvss = _RISK_SCORES.get(risk.group(1).lower(), 5.0) if risk else 5.0
    likely = state.group(1).startswith("LIKELY")
    return Finding(
        source="nmap",
        host=address,
        port=svc.port,
        proto=svc.proto,
        title=title,
        cvss=cvss,
        key=f"nse-{script_id}",
        description=sanitize_text(output, 1500),
        cves=sorted(set(_CVE_RE.findall(output or "")))[:10],
        confidence=60 if likely else 90,
    )
